package bootstrap_test

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"uuid"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/grpcreflect/v2"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1/iamauthzv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
	"github.com/felinics/memoh/v2/kernel/storage"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

// reValidOperationID matches stable lowerCamelCase ("streamLLMRelay") or kebab-case ("webhook-provider") IDs.
var reValidOperationID = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*(-[a-z0-9]+)*$`)

type credentialResolverFunc func(context.Context, iampub.CredentialRequest) (authctx.AuthContext, error)

type staffResolverFunc func(context.Context, string) (authctx.AuthContext, error)

type stubWorkerCloser struct {
	closed atomic.Int32
}

func TestOfflineRouterRegistrarAndWorkerContracts(t *testing.T) {
	t.Parallel()

	// 1. Default OSS APIConfig keeps admin_http and internal_rpc disabled (nil routers/registrars/servers).
	defaultCfg := bootstrap.DefaultAPIConfig()
	defaultAsm, err := bootstrap.BuildOfflineRoutersAndWorkers(defaultCfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers(default): %v", err)
	}
	t.Cleanup(func() { _ = defaultAsm.Close() })
	if defaultAsm.AdminRouter != nil || defaultAsm.AdminRegistrar != nil {
		t.Fatal("expected nil AdminRouter and AdminRegistrar when admin_http.enabled=false")
	}
	if defaultAsm.InternalRouter != nil || defaultAsm.InternalRegistrar != nil {
		t.Fatal("expected nil InternalRouter and InternalRegistrar when internal_rpc.enabled=false")
	}
	defaultServers := bootstrap.NewHTTPServers(defaultCfg, defaultAsm, nil)
	if defaultServers.Public == nil || defaultServers.Admin != nil || defaultServers.InternalRPC != nil {
		t.Fatalf("unexpected default HTTPServers: public=%v admin=%v internal=%v",
			defaultServers.Public != nil, defaultServers.Admin != nil, defaultServers.InternalRPC != nil)
	}

	// 2. Opt-in all-planes APIConfig mounts public, admin, and internal planes cleanly.
	allPlanesCfg := bootstrap.DefaultAPIConfig()
	allPlanesCfg.AdminHTTP.Enabled = true
	allPlanesCfg.InternalRPC.Enabled = true
	asm, err := bootstrap.BuildOfflineRoutersAndWorkers(allPlanesCfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers(allPlanes): %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	if valErr := asm.PublicRegistrar.ValidateAllAnnotated(); valErr != nil {
		t.Fatalf("PublicRegistrar.ValidateAllAnnotated() failed: %v", valErr)
	}
	if valErr := asm.AdminRegistrar.ValidateAllAnnotated(); valErr != nil {
		t.Fatalf("AdminRegistrar.ValidateAllAnnotated() failed: %v", valErr)
	}
	if valErr := asm.InternalRegistrar.ValidateAllAnnotated(); valErr != nil {
		t.Fatalf("InternalRegistrar.ValidateAllAnnotated() failed: %v", valErr)
	}

	pubProcs := asm.PublicRegistrar.Procedures()
	adminProcs := asm.AdminRegistrar.Procedures()
	if len(pubProcs) == 0 {
		t.Fatal("expected non-empty PublicRegistrar procedures")
	}
	if len(adminProcs) == 0 {
		t.Fatal("expected non-empty AdminRegistrar procedures")
	}

	validateRegistrarProcedures(t, "public", pubProcs, false)
	validateRegistrarProcedures(t, "admin", adminProcs, true)

	validateUniqueStrings(t, "public_connect_prefixes", asm.PublicRouter.ConnectPrefixes())
	validateUniqueStrings(t, "admin_connect_prefixes", asm.AdminRouter.ConnectPrefixes())
	if len(asm.PublicRouter.ConnectPrefixes()) == 0 {
		t.Fatal("expected mounted ConnectRPC service prefixes on PublicRouter")
	}
	if len(asm.AdminRouter.ConnectPrefixes()) == 0 {
		t.Fatal("expected mounted ConnectRPC service prefixes on AdminRouter")
	}

	seenOps := make(map[string]string)
	validateRouterRoutes(t, "public", asm.PublicRouter.Routes(), seenOps, false)
	validateRouterRoutes(t, "admin", asm.AdminRouter.Routes(), seenOps, true)

	// Verify /healthz and /readyz probes respond cleanly on public, admin, and internal routers offline.
	for name, rt := range map[string]*httpkit.Router{
		"public":   asm.PublicRouter,
		"admin":    asm.AdminRouter,
		"internal": asm.InternalRouter,
	} {
		for _, probePath := range []string{"/healthz", "/readyz"} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, probePath, nil)
			rec := httptest.NewRecorder()
			rt.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s returned %d, want 200", name, probePath, rec.Code)
			}
		}
	}

	// Verify River queue and consumer registration (zero orphan queues).
	queues := asm.Workers.Queues()
	if maxW, ok := queues[bootstrap.DomainEventsQueue]; !ok || maxW <= 0 {
		t.Fatalf("expected queue %q registered on Workers, got %v", bootstrap.DomainEventsQueue, queues)
	}
	if !slices.Contains(asm.Workers.Kinds(), (events.DeliverEventJobArgs{}).Kind()) {
		t.Fatalf("expected worker kind %q registered on Workers, got %v", (events.DeliverEventJobArgs{}).Kind(), asm.Workers.Kinds())
	}
	if slices.Contains(asm.Workers.Kinds(), "kernel.domain_event_fanout") {
		t.Fatalf("did not expect obsolete kernel.domain_event_fanout worker on Workers, got %v", asm.Workers.Kinds())
	}
	if asm.Notifications == nil || asm.Notifications.InAppWriter() == nil || asm.Notifications.PreferenceReader() == nil {
		t.Fatal("expected non-nil Notifications module, InAppWriter, and PreferenceReader on Assembly")
	}

	// Verify custom subscriber queues declared via Extension.RegisterEventSubscribers are auto-registered on Workers.
	customAsm, err := bootstrap.AssembleWithExtension(
		bootstrap.DefaultAPIConfig(),
		bootstrap.InfraDeps{},
		bootstrap.Extension{
			RegisterEventSubscribers: func(reg *events.SubscriberRegistry) {
				reg.Register(events.Subscriber{
					Name:         "ext.webhook_notifier",
					EventTypes:   []string{iampub.EventTeamCreatedV1},
					Queue:        "webhook_events",
					HandleEffect: func(_ context.Context, _ events.StoredEvent) error { return nil },
				})
			},
		},
	)
	if err != nil {
		t.Fatalf("AssembleWithExtension(custom subscriber): %v", err)
	}
	if maxW, ok := customAsm.Workers.Queues()["webhook_events"]; !ok || maxW <= 0 {
		t.Fatalf("expected custom subscriber queue webhook_events registered on Workers, got %v", customAsm.Workers.Queues())
	}

	if asm.IAM == nil || asm.EventSubscribers == nil || asm.Container == nil {
		t.Fatal("expected non-nil IAM, EventSubscribers, and Container on OSS Assembly")
	}

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		defaultAsm.PublicRouter,
		defaultCfg.Edge,
		bootstrap.NewPublicAuthenticator(defaultCfg, nil),
		nil,
	))
	pubSrv.Start()

	siteClient := sitev1connect.NewSiteServiceClient(rpckit.NewClient(pubSrv.Client(), pubSrv.URL))
	metaResp, err := siteClient.GetSiteMeta(t.Context(), &sitev1.GetSiteMetaRequest{})
	if err != nil {
		t.Fatalf("SiteService.GetSiteMeta failed on OSS public router: %v", err)
	}
	caps := metaResp.GetCapabilities()
	if metaResp.GetEdition() != "oss" ||
		caps.GetWaitlistEnabled() ||
		caps.GetTenancyMode() != sitev1.TenancyMode_TENANCY_MODE_SINGLE ||
		caps.GetAdmissionMode() != sitev1.AdmissionMode_ADMISSION_MODE_INVITE_ONLY ||
		!slices.Equal(caps.GetAuthMethods(), []string{"password"}) ||
		!slices.Equal(caps.GetFeatures(), []string{"iam.invite_link", "iam.totp", "notifications.in_app"}) ||
		metaResp.GetDefaultLocale() != "en-US" ||
		!slices.Equal(metaResp.GetSupportedLocales(), []string{"en-US", "zh-CN", "zh-HK", "ja-JP"}) {
		t.Fatalf("unexpected OSS SiteMeta: %+v", metaResp)
	}
}

func validateRegistrarProcedures(
	t *testing.T,
	regName string,
	procs []rpckit.ProcedureMeta,
	requireStaff bool,
) {
	t.Helper()

	seenProc := make(map[string]bool, len(procs))
	for _, p := range procs {
		if !p.Annotated {
			t.Errorf("[%s] procedure %s is missing valid (memoh.common.v1.method_auth) annotation", regName, p.Procedure)
		}
		if seenProc[p.Procedure] {
			t.Errorf("[%s] duplicate procedure %q", regName, p.Procedure)
		}
		seenProc[p.Procedure] = true

		if requireStaff {
			if p.Plane != commonv1.Plane_PLANE_STAFF {
				t.Errorf("[%s] admin procedure %s must declare PLANE_STAFF, got %v", regName, p.Procedure, p.Plane)
			}
			if p.Procedure == iamadminv1connect.StaffServiceBreakGlassLoginProcedure {
				if p.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC || p.Permission != "" {
					t.Errorf("[%s] emergency login must be AUTH_REQUIREMENT_PUBLIC on staff plane: %+v", regName, p)
				}
				continue
			}
			if p.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
				t.Errorf("[%s] admin procedure %s must declare AUTH_REQUIREMENT_REQUIRED, got %v", regName, p.Procedure, p.Auth)
			}
			switch p.Procedure {
			case iamadminv1connect.StaffServiceGetStaffMeProcedure, iamadminv1connect.StaffServiceStaffLogoutProcedure:
				if p.Permission != "" {
					t.Errorf("[%s] staff self-service %s must not require extra permission beyond authentication: %+v", regName, p.Procedure, p)
				}
				continue
			}
			if !strings.HasPrefix(string(p.Permission), "staff:") {
				t.Errorf("[%s] admin procedure %s must require staff:* permission, got %q", regName, p.Procedure, p.Permission)
			}
			continue
		}

		if p.Plane != commonv1.Plane_PLANE_CUSTOMER {
			t.Errorf("[%s] public registrar procedure %s must declare PLANE_CUSTOMER, got %v", regName, p.Procedure, p.Plane)
		}
		if p.Auth == commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED && p.Scope == commonv1.AuthScope_AUTH_SCOPE_TEAM && strings.TrimSpace(string(p.Permission)) == "" {
			t.Errorf("[%s] team-scoped procedure %s must declare an explicit permission", regName, p.Procedure)
		}
	}
}

func validateUniqueStrings(t *testing.T, label string, items []string) {
	t.Helper()
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		if seen[item] {
			t.Errorf("[%s] duplicate entry %q", label, item)
		}
		seen[item] = true
	}
}

func validateRouterRoutes(
	t *testing.T,
	routerName string,
	routes []httpkit.RouteMeta,
	seenOps map[string]string,
	requireStaff bool,
) {
	t.Helper()

	seenMethodPath := make(map[string]string, len(routes))
	for _, rt := range routes {
		if rt.Method == "" || rt.Path == "" {
			t.Errorf("[%s] route has empty method or path: %+v", routerName, rt)
		}
		key := rt.Method + " " + rt.Path
		if prevOp, dup := seenMethodPath[key]; dup {
			t.Errorf("[%s] duplicate (Method, Path) %q between %q and %q", routerName, key, prevOp, rt.OperationID)
		}
		seenMethodPath[key] = rt.OperationID

		if !reValidOperationID.MatchString(rt.OperationID) {
			t.Errorf("[%s] invalid OperationID %q on %s", routerName, rt.OperationID, key)
		}
		if prevRoute, dup := seenOps[rt.OperationID]; dup {
			t.Errorf("[%s] duplicate OperationID %q across %s and %s", routerName, rt.OperationID, prevRoute, key)
		}
		seenOps[rt.OperationID] = routerName + ":" + key

		if strings.TrimSpace(string(rt.Permission)) == "" {
			t.Errorf("[%s] route %s (%s) has empty Permission", routerName, key, rt.OperationID)
		}
		if requireStaff {
			switch key {
			case "GET /admin/auth/v1/oidc/start", "GET /admin/auth/v1/oidc/callback":
				if rt.Permission != authctx.Public {
					t.Errorf("[%s] staff login ceremony must be anonymous on the admin listener: %+v", routerName, rt)
				}
				continue
			}
			permStr := string(rt.Permission)
			if rt.Permission != authctx.StaffReadOnly && !strings.HasPrefix(permStr, "staff:") {
				t.Errorf("[%s] admin route %s (%s) must require staff:* permission, got %q", routerName, key, rt.OperationID, rt.Permission)
			}
		}
	}
}

func TestGlobalDomainErrorCodeUniqueness(t *testing.T) {
	t.Parallel()

	// Explicit compile-time verification of exported domain error constants.
	explicitCodes := []string{
		iampub.CodeInvalidInput,
		iampub.CodeEmailTaken,
		iampub.CodeTeamSlugTaken,
		iampub.CodeTeamNotFound,
		iampub.CodeUserNotFound,
		iampub.CodeMemberAlreadyExists,
		iampub.CodeTeamForbidden,
		iampub.CodeRegistrationDisabled,
		iampub.CodeEmailDeliveryUnavailable,
		iampub.CodeStoreFailed,
		notifpub.CodeInvalidInput,
		notifpub.CodeInboxItemNotFound,
		notifpub.CodeMandatoryCategory,
		notifpub.CodePreconditionFailed,
		notifpub.CodeStoreFailed,
	}
	seenExplicit := make(map[string]bool, len(explicitCodes))
	for _, code := range explicitCodes {
		if strings.TrimSpace(code) == "" {
			t.Fatal("domain error code must not be empty")
		}
		if seenExplicit[code] {
			t.Fatalf("duplicate domain error code %q", code)
		}
		seenExplicit[code] = true
	}

	// Include every concrete domain in the error code uniqueness check.
	domainsDir := filepath.Join("..", "domains")
	entries, err := os.ReadDir(domainsDir)
	if err != nil {
		t.Fatalf("read domains dir: %v", err)
	}

	seenAST := make(map[string]string)
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "_template" || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		publicDir := filepath.Join(domainsDir, entry.Name(), "public")
		pubFiles, globErr := filepath.Glob(filepath.Join(publicDir, "*.go"))
		if globErr != nil {
			t.Fatalf("glob %s: %v", publicDir, globErr)
		}
		for _, pubFile := range pubFiles {
			if strings.HasSuffix(pubFile, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			parsed, parseErr := parser.ParseFile(fset, pubFile, nil, 0)
			if parseErr != nil {
				t.Fatalf("parse %s: %v", pubFile, parseErr)
			}
			for _, decl := range parsed.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if !strings.HasPrefix(name.Name, "Code") || i >= len(vs.Values) {
							continue
						}
						lit, ok := vs.Values[i].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						val, unqErr := strconv.Unquote(lit.Value)
						if unqErr != nil {
							t.Fatalf("unquote %s in %s: %v", name.Name, pubFile, unqErr)
						}
						if prevDomain, dup := seenAST[val]; dup {
							t.Errorf("duplicate error code %q declared in both %s and %s", val, prevDomain, entry.Name())
						}
						seenAST[val] = entry.Name()
					}
				}
			}
		}
	}
	if len(seenAST) < len(explicitCodes) {
		t.Fatalf("AST scan found %d error codes, expected at least %d", len(seenAST), len(explicitCodes))
	}
}

func TestAllDevConfigsLoadAndValidateCleanly(t *testing.T) {
	t.Parallel()

	configsDir := filepath.Join("..", "deploy", "configs")
	entries, err := os.ReadDir(configsDir)
	if err != nil {
		t.Fatalf("read %s: %v", configsDir, err)
	}

	loaders := map[string]func(path string) error{
		"oss.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultAllInOneConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.DB.DSN.IsEmpty() || cfg.Migrator.DSN.IsEmpty() {
				t.Fatal("expected non-empty db.dsn and migrator.dsn in oss.yaml")
			}
			if cfg.AdminHTTP.Enabled || cfg.InternalRPC.Enabled {
				t.Fatalf("expected admin_http and internal_rpc disabled by default in oss.yaml, got admin=%v internal=%v",
					cfg.AdminHTTP.Enabled, cfg.InternalRPC.Enabled)
			}
			if cfg.Redis.Enabled() {
				t.Fatalf("expected zero-Redis default in oss.yaml, got addrs=%v", cfg.Redis.Addrs)
			}
			if !cfg.Security.IsPrivateNetwork() {
				t.Fatalf("expected security.transport_mode=private_network in oss.yaml, got %q", cfg.Security.TransportMode)
			}
			if cfg.PublicHTTP.Addr != ":18080" || cfg.AdminHTTP.Addr != ":18081" || cfg.InternalRPC.HTTP.Addr != ":19090" {
				t.Fatalf("unexpected listener addrs in oss.yaml: %+v", cfg)
			}
			return nil
		},
		"oss.selfhost.example.yaml": func(p string) error {
			// Production template intentionally omits secrets (supplied via MEMOH_* env vars),
			// so loading without env must fail on missing db.dsn/secret rather than unknown YAML keys.
			_, loadErr := config.Load(bootstrap.DefaultAllInOneConfig(), []string{p}, "")
			if loadErr == nil {
				t.Fatal("expected oss.selfhost.example.yaml without env secrets to fail Validate()")
			}
			if strings.Contains(loadErr.Error(), "config: decode:") {
				return loadErr
			}
			return nil
		},
	}

	seenYAML := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		seenYAML[entry.Name()] = true
		loader, ok := loaders[entry.Name()]
		if !ok {
			t.Fatalf("untested YAML config file %q in %s: register a contract loader in TestAllDevConfigsLoadAndValidateCleanly", entry.Name(), configsDir)
		}
		fullPath := filepath.Join(configsDir, entry.Name())
		if loadErr := loader(fullPath); loadErr != nil {
			t.Fatalf("config %s failed to load or validate: %v", fullPath, loadErr)
		}
	}

	for wantFile := range loaders {
		if !seenYAML[wantFile] {
			t.Fatalf("expected %s to exist in %s", wantFile, configsDir)
		}
	}

	// Least-privilege separation check: loading oss.yaml (containing migrator section)
	// into APIConfig or WorkerProcessConfig MUST fail fast via ErrorUnused!
	ossPath := filepath.Join(configsDir, "oss.yaml")
	if _, err := config.Load(bootstrap.DefaultAPIConfig(), []string{ossPath}, ""); err == nil {
		t.Fatal("expected APIConfig to reject migrator/worker keys in oss.yaml via ErrorUnused")
	}
	if _, err := config.Load(bootstrap.DefaultWorkerProcessConfig(), []string{ossPath}, ""); err == nil {
		t.Fatal("expected WorkerProcessConfig to reject API/migrator keys in oss.yaml via ErrorUnused")
	}
}

func TestSelfHostExampleConfigValidatesWithTwoEnvVars(t *testing.T) {
	t.Setenv("SELFHOST_TEST_SECURITY__SECRET_KEY", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
	t.Setenv("SELFHOST_TEST_DB__DSN", "postgres://memoh:StrongSelfHostPass#2026@postgres:5432/memoh?sslmode=disable")

	examplePath := filepath.Join("..", "deploy", "configs", "oss.selfhost.example.yaml")
	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{examplePath}, "SELFHOST_TEST_")
	if err != nil {
		t.Fatalf("load oss.selfhost.example.yaml with 2 env vars failed: %v", err)
	}
	if cfg.Env != "production" || !cfg.Security.IsPrivateNetwork() || cfg.AdminHTTP.Enabled || cfg.InternalRPC.Enabled || cfg.Redis.Enabled() {
		t.Fatalf("unexpected selfhost example config: env=%q transport=%q admin=%v internal=%v redis=%v",
			cfg.Env, cfg.Security.TransportMode, cfg.AdminHTTP.Enabled, cfg.InternalRPC.Enabled, cfg.Redis.Enabled())
	}
	if !cfg.Migrator.DSN.IsEmpty() || cfg.EffectiveMigratorConfig().DSN.ExposeSecret() != cfg.DB.DSN.ExposeSecret() {
		t.Fatal("expected oss.selfhost.example.yaml to rely on single-DSN migrator fallback")
	}
}

func TestAuthenticatorsRejectSyntheticDevTokensEvenInLocalEnv(t *testing.T) {
	t.Parallel()

	devCfg := bootstrap.DefaultAPIConfig()
	devCfg.Env = "local"
	pubAuth := bootstrap.NewPublicAuthenticator(devCfg, nil)
	adminAuth := bootstrap.NewAdminAuthenticator(devCfg, nil)

	const (
		actorUUID = "01950000-0000-7000-8000-000000000001"
		teamUUID  = "01950000-0000-7000-8000-000000000010"
	)

	// DEV-01: synthetic Bearer dev:... and Bearer dev-staff:... MUST ALWAYS fail closed even in local dev!
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	req.Header.Set("Authorization", "Bearer dev:"+actorUUID+":"+teamUUID+":OWNER")
	if _, err := pubAuth.Authenticate(req); err == nil {
		t.Fatal("expected synthetic Bearer dev:... customer token to be rejected even in env=local")
	}

	staffReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamadminv1connect.AccountServiceListUsersProcedure, nil)
	staffReq.Header.Set("Authorization", "Bearer dev-staff:"+actorUUID+":SUPERADMIN")
	if _, err := adminAuth.Authenticate(staffReq); err == nil {
		t.Fatal("expected synthetic Bearer dev-staff:... token to be rejected on admin plane even in env=local")
	}
	if _, err := pubAuth.Authenticate(staffReq); err == nil {
		t.Fatal("expected synthetic Bearer dev-staff:... token to be rejected on public plane")
	}
}

func TestPublicAuthenticatorHonorsConfiguredTeamHeader(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "prod"
	cfg.Edge.TeamHeader = "X-Custom-Tenant-Id"

	pat, _, _, err := crypto.GenerateStructuredToken("mc_pat_live", 0)
	if err != nil {
		t.Fatal(err)
	}
	teamID := uuid.NewV7()
	actorID := uuid.NewV7()

	authn := bootstrap.NewPublicAuthenticator(cfg, credentialResolverFunc(func(_ context.Context, in iampub.CredentialRequest) (authctx.AuthContext, error) {
		if !in.TeamSupplied || in.TeamID != teamID {
			t.Errorf("expected custom team header %s to resolve team %s, got supplied=%v id=%s", cfg.Edge.TeamHeader, teamID, in.TeamSupplied, in.TeamID)
		}
		return authctx.AuthContext{
			Plane:          authctx.PlaneMachine,
			ActorID:        actorID,
			TeamID:         teamID,
			CredentialKind: authctx.CredentialPAT,
			Permissions:    []authctx.Permission{iampub.PermTeamRead},
		}, nil
	}))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("X-Custom-Tenant-Id", iampub.TeamIDFromUUID(teamID).String())
	ac, err := authn.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate with custom TeamHeader failed: %v", err)
	}
	if ac.TeamID != teamID {
		t.Fatalf("resolved TeamID = %s, want %s", ac.TeamID, teamID)
	}
}

func (f credentialResolverFunc) ResolveCredential(ctx context.Context, in iampub.CredentialRequest) (authctx.AuthContext, error) {
	return f(ctx, in)
}

func TestPublicAuthCredentialSourcesAndTeamBinding(t *testing.T) {
	t.Parallel()
	key, _, _, err := crypto.GenerateStructuredToken("mc_tk_live", 0)
	if err != nil {
		t.Fatal(err)
	}
	pat, _, _, err := crypto.GenerateStructuredToken("mc_pat_test", 0)
	if err != nil {
		t.Fatal(err)
	}
	invite, _, _, err := crypto.GenerateStructuredToken("mc_inv", 0)
	if err != nil {
		t.Fatal(err)
	}
	tampered := "xc" + key[2:]
	const secure = "__Host-memoh_sid"
	const local = "memoh_sid"
	session := strings.Repeat("A", iampub.SessionTokenLength)
	localSession := strings.Repeat("b", iampub.SessionTokenLength)
	team := uuid.NewV4()
	mismatch := uuid.NewV4()
	actor := uuid.NewV4()

	for _, tc := range []struct {
		name, auth, cookie, header   string
		local, supplied, reject      bool
		kind                         authctx.CredentialKind
		token                        string
		requestedTeam, effectiveTeam uuid.UUID
	}{
		{name: "none"},
		{name: "secure cookie", cookie: secure + "=" + session, kind: authctx.CredentialSession, token: session},
		{name: "local cookie", cookie: local + "=" + localSession, local: true, kind: authctx.CredentialSession, token: localSession},
		{name: "prefer secure cookie locally", cookie: local + "=" + localSession + "; " + secure + "=" + session, local: true, kind: authctx.CredentialSession, token: session},
		{name: "ignore local cookie on HTTPS", cookie: local + "=" + localSession},
		{name: "opaque bearer", auth: "Bearer " + session, cookie: secure + "=" + session, reject: true},
		{name: "machine cookie", cookie: secure + "=" + key, reject: true},
		{name: "explicit empty bearer", auth: "Bearer", cookie: secure + "=" + session, reject: true},
		{name: "malformed bearer", auth: "Bearer " + tampered, cookie: secure + "=" + session, reject: true},
		{name: "invalid team key CRC skips resolver", auth: "Bearer " + corruptCredentialCRC(key), reject: true},
		{name: "invalid PAT CRC skips resolver", auth: "Bearer " + corruptCredentialCRC(pat), reject: true},
		{name: "unrecognized structured token", auth: "Bearer " + invite, reject: true},
		{name: "key bearer overrides cookie", auth: "bEaReR " + key, cookie: secure + "=" + session, kind: authctx.CredentialTeamAPIKey, token: key, effectiveTeam: team},
		{name: "key mismatched team", auth: "Bearer " + key, header: mismatch.String(), supplied: true, requestedTeam: mismatch, kind: authctx.CredentialTeamAPIKey, token: key},
		{name: "key malformed team rejected", auth: "Bearer " + key, header: "bad", supplied: true, reject: true},
		{name: "key explicit empty team rejected", auth: "Bearer " + key, header: " ", supplied: true, reject: true},
		{name: "PAT matching team", auth: "Bearer " + pat, header: team.String(), supplied: true, requestedTeam: team, effectiveTeam: team, kind: authctx.CredentialPAT, token: pat},
		{name: "PAT no implicit team", auth: "Bearer " + pat, kind: authctx.CredentialPAT, token: pat},
		{name: "team ID returned by RPC", auth: "Bearer " + pat, header: iampub.TeamIDFromUUID(team).String(), supplied: true, requestedTeam: team, effectiveTeam: team, kind: authctx.CredentialPAT, token: pat},
		{name: "session explicit team", cookie: secure + "=" + session, header: team.String(), supplied: true, requestedTeam: team, effectiveTeam: team, kind: authctx.CredentialSession, token: session},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls int
			cfg := bootstrap.DefaultAPIConfig()
			cfg.Env = "prod"
			authn := bootstrap.NewPublicAuthenticator(cfg, credentialResolverFunc(func(_ context.Context, in iampub.CredentialRequest) (authctx.AuthContext, error) {
				calls++
				if in.Kind != tc.kind || in.Token != tc.token || in.TeamSupplied != tc.supplied || in.TeamID != tc.requestedTeam {
					t.Error("resolver received incorrect credential source, kind, or requested team")
				}
				plane := authctx.PlaneMachine
				if in.Kind == authctx.CredentialSession {
					plane = authctx.PlaneCustomer
				}
				return authctx.AuthContext{Plane: plane, ActorID: actor, TeamID: team, CredentialKind: in.Kind, Permissions: []authctx.Permission{iampub.PermTeamRead}}, nil
			}))
			ctx := httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: tc.local})
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
			if tc.cookie != "" {
				req.Header.Set("Cookie", tc.cookie)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.supplied {
				req.Header.Set("X-Memoh-Team-Id", tc.header)
			}
			ac, err := authn.Authenticate(req)
			if tc.reject {
				if err == nil || calls != 0 {
					t.Fatalf("precheck error = %v, resolver calls = %d", err, calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "" {
				if ac.Plane != authctx.PlaneAnonymous || calls != 0 {
					t.Fatal("no credential should resolve anonymously without I/O")
				}
				return
			}
			if calls != 1 || ac.CredentialKind != tc.kind || ac.TeamID != tc.effectiveTeam || (ac.TeamID == uuid.Nil() && len(ac.Permissions) != 0) {
				t.Fatalf("unexpected resolved context: %+v, calls=%d", ac, calls)
			}
		})
	}
}

func corruptCredentialCRC(token string) string {
	last := "0"
	if token[len(token)-1] == '0' {
		last = "1"
	}
	return token[:len(token)-1] + last
}

func TestPublicAuthProtectedConnectPrecheck(t *testing.T) {
	t.Parallel()
	cfg := bootstrap.DefaultAPIConfig()
	cfg.AdminHTTP.Enabled = true
	cfg.InternalRPC.Enabled = true
	asm, err := bootstrap.BuildOfflineRoutersAndWorkers(cfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers: %v", err)
	}
	var calls atomic.Int32
	authn := bootstrap.NewPublicAuthenticator(cfg, credentialResolverFunc(func(context.Context, iampub.CredentialRequest) (authctx.AuthContext, error) {
		calls.Add(1)
		return authctx.AuthContext{}, nil
	}))
	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(asm.PublicRouter, cfg.Edge, authn, nil))
	srv.Start()
	client := iamv1connect.NewTeamServiceClient(rpckit.NewClient(srv.Client(), srv.URL))
	ctx, info := connect.NewClientContext(t.Context())
	info.RequestHeader().Set("Authorization", "Bearer mc_tk_live_bad_checksum")
	if _, err := client.GetCurrentTeam(ctx, &iamv1.GetCurrentTeamRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated || calls.Load() != 0 {
		t.Fatalf("invalid key: calls=%d err=%v", calls.Load(), err)
	}
}

func (fn staffResolverFunc) ResolveStaffSession(ctx context.Context, token string) (authctx.AuthContext, error) {
	return fn(ctx, token)
}

func TestStaffAuthPreservesResolverPermissions(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "prod"
	staffID := uuid.NewV4()
	expected := authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     staffID,
		StaffRole:   "OPS",
		Permissions: []authctx.Permission{authctx.StaffReadOnly, iampub.PermStaffWrite},
	}
	resolver := staffResolverFunc(func(_ context.Context, tok string) (authctx.AuthContext, error) {
		if tok != "real-staff-session-token" {
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "bad token")
		}
		return expected, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer real-staff-session-token")
	got, err := bootstrap.NewAdminAuthenticator(cfg, resolver).Authenticate(req)
	if err != nil {
		t.Fatalf("AdminAuthenticator failed: %v", err)
	}
	if got.Plane != authctx.PlaneStaff || got.ActorID != staffID || got.CredentialKind != authctx.CredentialStaffSession || !slices.Equal(got.Permissions, expected.Permissions) {
		t.Fatalf("unexpected resolved staff context: %+v", got)
	}
}

func TestStaffAuthCustomRolesStartupValidation(t *testing.T) {
	t.Parallel()

	t.Run("valid custom role passes", func(t *testing.T) {
		t.Parallel()
		cfg := bootstrap.DefaultAPIConfig()
		cfg.AdminHTTP.Enabled = true
		cfg.IAM.StaffAuth.OIDC.Enabled = true
		cfg.IAM.StaffAuth.OIDC.IssuerURL = "https://idp.memoh.example"
		cfg.IAM.StaffAuth.OIDC.ClientID = "staff-client"
		cfg.IAM.StaffAuth.OIDC.ClientSecret = config.NewSecret("staff-oidc-client-secret")
		cfg.IAM.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
			{
				Name:        "SUPPORT_AGENT",
				Priority:    40,
				Permissions: []string{"staff:read", "staff:iam:write"},
			},
		}
		cfg.IAM.StaffAuth.OIDC.GroupRoleMapping = map[string]string{
			"support": "SUPPORT_AGENT",
		}
		if _, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{}); err != nil {
			t.Fatalf("expected valid custom role config to pass startup validation, got: %v", err)
		}
	})

	for name, mutate := range map[string]func(*bootstrap.APIConfig){
		"unknown_permission": func(c *bootstrap.APIConfig) {
			c.IAM.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
				{Name: "GHOST_ROLE", Priority: 20, Permissions: []string{"staff:nonexistent:write"}},
			}
		},
		"override_builtin_role": func(c *bootstrap.APIConfig) {
			c.IAM.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
				{Name: "OPS", Priority: 20, Permissions: []string{"staff:read"}},
			}
		},
		"unmapped_oidc_group_role": func(c *bootstrap.APIConfig) {
			c.IAM.StaffAuth.OIDC.Enabled = true
			c.IAM.StaffAuth.OIDC.IssuerURL = "https://idp.memoh.example"
			c.IAM.StaffAuth.OIDC.ClientID = "staff-client"
			c.IAM.StaffAuth.OIDC.ClientSecret = config.NewSecret("staff-oidc-client-secret")
			c.IAM.StaffAuth.OIDC.GroupRoleMapping = map[string]string{
				"finance": "FINANCE",
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := bootstrap.DefaultAPIConfig()
			cfg.AdminHTTP.Enabled = true
			mutate(&cfg)
			if _, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{}); err == nil {
				t.Fatalf("expected AssembleWithExtension to fail fast for %s", name)
			}
		})
	}
}

func TestMergeExtensionsExternalFlagsRegistryAndAdminEdgeProxy(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "local"
	cfg.AdminHTTP.Enabled = true
	cfg.IAM.AdmissionMode = iampub.AdmissionWaitlist
	cfg.Edge.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	cfg.Edge.AllowLocalPlainHTTP = true
	cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"

	// External Flags / FlagRegistry must receive core IAM flags directly.
	extFlagReg := flags.NewRegistry()
	extFlagStore := flags.NewStoreWithRegistry(extFlagReg, nil, nil)

	var hookOrder []string
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{
		Flags:        extFlagStore,
		FlagRegistry: extFlagReg,
	}, bootstrap.Extension{
		RegisterFlags: func(*flags.Registry) error {
			hookOrder = append(hookOrder, "base.flags")
			return nil
		},
		RegisterEventSubscribers: func(*events.SubscriberRegistry) {
			hookOrder = append(hookOrder, "base.events")
		},
		ExtraWorkers: func(*jobs.Registry) {
			hookOrder = append(hookOrder, "base.workers")
		},
		ExtraPublicMount: func(*rpckit.ServiceRegistrar, *httpkit.Router) {
			hookOrder = append(hookOrder, "base.public")
		},
		Notifications: notifspi.Extension{
			ExtraCategories: []notifspi.CategorySpec{
				{
					Category:        "TEST_BASE",
					OptOutPolicy:    notifpub.OptOutConfigurable,
					DefaultChannels: map[notifpub.Channel]bool{notifpub.ChannelInApp: true},
				},
			},
		},
		BuildOverlay: func(rt bootstrap.CoreRuntime) bootstrap.Extension {
			if rt.FlagRegistry != extFlagReg || rt.FlagStore != extFlagStore {
				t.Error("expected CoreRuntime to expose caller-provided FlagRegistry and FlagStore")
			}
			return bootstrap.Extension{
				RegisterFlags: func(*flags.Registry) error {
					hookOrder = append(hookOrder, "overlay.flags")
					return nil
				},
				RegisterEventSubscribers: func(*events.SubscriberRegistry) {
					hookOrder = append(hookOrder, "overlay.events")
				},
				ExtraWorkers: func(*jobs.Registry) {
					hookOrder = append(hookOrder, "overlay.workers")
				},
				ExtraPublicMount: func(*rpckit.ServiceRegistrar, *httpkit.Router) {
					hookOrder = append(hookOrder, "overlay.public")
				},
				ExtraAdminMount: func(_ *rpckit.ServiceRegistrar, router *httpkit.Router) {
					router.RegisterRawHTTP(httpkit.RawRouteSpec{
						Method:      http.MethodGet,
						Path:        "/admin/v1/echo-ip",
						OperationID: "testEchoAdminClientIP",
					}, authctx.Public, func(w http.ResponseWriter, r *http.Request) {
						meta := httpkit.RequestMetaFromContext(r.Context())
						w.Header().Set("X-Observed-Client-Ip", meta.ClientIP)
						w.Header().Set("X-Observed-Local-Http", strconv.FormatBool(meta.LocalPlainHTTP))
						w.WriteHeader(http.StatusOK)
					})
				},
			}
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}

	// Core IAM kill-switch flag must be registered in extFlagReg while admission mode stays inside IAM domain settings.
	if _, ok := extFlagReg.Lookup(iampub.FlagTeamCreationPaused); !ok {
		t.Fatal("expected external FlagRegistry to receive FlagTeamCreationPaused")
	}
	if _, ok := extFlagReg.Lookup("iam.registration.mode"); ok {
		t.Fatal("iam.registration.mode must not be registered in global FlagRegistry")
	}
	if got := asm.IAM.ResolveAdmissionMode(t.Context()); got != iampub.AdmissionWaitlist {
		t.Fatalf("asm.IAM.ResolveAdmissionMode() = %q, want WAITLIST", got)
	}
	_ = extFlagStore

	// mergeExtensions must chain both base and overlay callbacks in order.
	for _, want := range []string{
		"base.flags", "overlay.flags",
		"base.events", "overlay.events",
		"base.workers", "overlay.workers",
		"base.public", "overlay.public",
	} {
		if !slices.Contains(hookOrder, want) {
			t.Errorf("expected merged extension hook %q to run, got %v", want, hookOrder)
		}
	}

	// Admin edge middleware must inherit TrustedProxyCIDRs and AllowLocalPlainHTTP on :18081.
	servers := bootstrap.NewHTTPServers(cfg, asm, nil)
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	adminSrv.Start()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, adminSrv.URL+"/admin/v1/echo-ip", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.42")
	resp, err := adminSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotIP := resp.Header.Get("X-Observed-Client-Ip"); gotIP != "198.51.100.42" {
		t.Fatalf("adminEdge did not honor TrustedProxyCIDRs: got client IP %q, want 198.51.100.42", gotIP)
	}
	if gotLocal := resp.Header.Get("X-Observed-Local-Http"); gotLocal != "false" {
		t.Fatalf("forwarded external client through loopback proxy must not set LocalPlainHTTP=true, got %q", gotLocal)
	}

	directReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, adminSrv.URL+"/admin/v1/echo-ip", nil)
	if err != nil {
		t.Fatal(err)
	}
	directResp, err := adminSrv.Client().Do(directReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = directResp.Body.Close()
	if gotLocal := directResp.Header.Get("X-Observed-Local-Http"); gotLocal != "true" {
		t.Fatalf("adminEdge did not inherit AllowLocalPlainHTTP on direct loopback request: got %q, want true", gotLocal)
	}
}

func TestPublicAuthExplicitInvalidBearerDoesNotInvokePublicRPC(t *testing.T) {
	t.Parallel()

	var streamHandlerCalls atomic.Int32
	const streamPrefix = "/testpublic.v1.StreamService/"
	const streamProc = streamPrefix + "WatchPublicFeed"

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "prod"
	cfg.InternalRPC.SharedSecret = config.NewSecret("prod-internal-rpc-secret-32-chars-minimum")
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{
		ExtraPublicMount: func(reg *rpckit.ServiceRegistrar, rt *httpkit.Router) {
			sd := rpckittest.BuildServiceDescriptor(t, rpckittest.ServiceSpec{
				Package: "testpublic.v1",
				Name:    "StreamService",
				Auth:    &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
				Methods: []rpckittest.MethodSpec{
					{
						Name:            "WatchPublicFeed",
						Auth:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
						ServerStreaming: true,
					},
				},
			})
			reg.MountRouter(rt, sd, func(srv *connect.Server) {
				srv.Register(connect.Method{
					Spec: connect.Spec{
						StreamType: connect.StreamTypeServer,
						Procedure:  streamProc,
					},
					Handler: func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
						var req wrapperspb.StringValue
						if err := stream.Receive(&req); err != nil {
							return err
						}
						streamHandlerCalls.Add(1)
						return stream.Send(wrapperspb.String("feed:" + req.GetValue()))
					},
				})
			})
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	servers := bootstrap.NewHTTPServers(cfg, asm, nil)
	srv := httptest.NewTestServer(t, servers.Public.Handler)
	srv.Start()

	cli := rpckit.NewClient(srv.Client(), srv.URL)

	// Unary AUTH_REQUIREMENT_PUBLIC RPC rejects explicit invalid Bearer while allowing stale cookies.
	client := sitev1connect.NewSiteServiceClient(cli)
	badCtx, badInfo := connect.NewClientContext(t.Context())
	badInfo.RequestHeader().Set("Authorization", "Bearer mc_tk_live_bogus")
	if _, callErr := client.GetSiteMeta(badCtx, &sitev1.GetSiteMetaRequest{}); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("invalid bearer reached an anonymous unary RPC: %v", callErr)
	}
	staleCtx, staleInfo := connect.NewClientContext(t.Context())
	staleInfo.RequestHeader().Set("Cookie", "__Host-memoh_sid=stale")
	if _, callErr := client.GetSiteMeta(staleCtx, &sitev1.GetSiteMetaRequest{}); callErr != nil {
		t.Fatalf("stale browser cookie blocked anonymous unary RPC: %v", callErr)
	}

	// Streaming AUTH_REQUIREMENT_PUBLIC RPC ALSO rejects explicit invalid Bearer without invoking the stream handler.
	streamSpec := connect.Spec{StreamType: connect.StreamTypeServer, Procedure: streamProc}
	badStreamCtx, badStreamInfo := connect.NewClientContext(t.Context())
	badStreamInfo.RequestHeader().Set("Authorization", "Bearer mc_tk_live_bogus")
	badStream, err := cli.CallServerStream(badStreamCtx, streamSpec, wrapperspb.String("hello"))
	if err == nil {
		var msg wrapperspb.StringValue
		err = badStream.Receive(&msg)
		_ = badStream.Close()
	}
	if connect.CodeOf(err) != connect.CodeUnauthenticated || streamHandlerCalls.Load() != 0 {
		t.Fatalf("invalid bearer reached a public streaming RPC: calls=%d err=%v", streamHandlerCalls.Load(), err)
	}

	cookieStreamCtx, cookieStreamInfo := connect.NewClientContext(t.Context())
	cookieStreamInfo.RequestHeader().Set("Cookie", "__Host-memoh_sid=stale")
	okStream, err := cli.CallServerStream(cookieStreamCtx, streamSpec, wrapperspb.String("hello"))
	if err != nil {
		t.Fatalf("stale cookie blocked public streaming RPC open: %v", err)
	}
	defer func() { _ = okStream.Close() }()
	var got wrapperspb.StringValue
	if recvErr := okStream.Receive(&got); recvErr != nil || got.GetValue() != "feed:hello" {
		t.Fatalf("unexpected public stream message: msg=%v err=%v", got.GetValue(), recvErr)
	}
	var eofMsg wrapperspb.StringValue
	if eofErr := okStream.Receive(&eofMsg); !errors.Is(eofErr, io.EOF) {
		t.Fatalf("expected clean stream EOF, got err=%v", eofErr)
	}
}

func TestOfflineHTTPServersWithMissingAssembly(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.AdminHTTP.Enabled = true
	cfg.InternalRPC.Enabled = true
	servers := bootstrap.NewHTTPServers(cfg, nil, nil)
	for _, srv := range []*http.Server{servers.Public, servers.Admin, servers.InternalRPC} {
		for _, path := range []string{"/healthz", "/readyz"} {
			recorder := httptest.NewRecorder()
			srv.Handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
			if recorder.Code != http.StatusOK {
				t.Errorf("%s%s without assembly: status = %d", srv.Addr, path, recorder.Code)
			}
		}
	}
}

func TestNonDevConfigValidationFailClosed(t *testing.T) {
	t.Parallel()

	prodBase := func() bootstrap.APIConfig {
		cfg := bootstrap.DefaultAPIConfig()
		cfg.Env = "production"
		cfg.AdminHTTP.Enabled = true
		cfg.InternalRPC.Enabled = true
		cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=require")
		cfg.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-admin-secret@db.memoh.example:5432/memoh?sslmode=require")
		cfg.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-admin-rw-secret@db.memoh.example:5432/memoh?sslmode=require")
		cfg.Redis.Addrs = []string{"redis.memoh.example:6379"}
		cfg.Redis.TLSEnabled = true
		cfg.InternalRPC.SharedSecret = config.NewSecret("prod-internal-rpc-secret-minimum-length")
		cfg.IAM.Tenancy.Mode = iampub.TenancyModeMulti
		cfg.IAM.AdmissionMode = iampub.AdmissionOpen
		cfg.IAM.PublicBaseURL = "https://api.memoh.example"
		cfg.IAM.AdminBaseURL = "https://admin-api.memoh.example"
		cfg.IAM.FrontendBaseURL = "https://app.memoh.example"
		cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
		cfg.IAM.WebAuthn.RPID = "app.memoh.example"
		cfg.IAM.WebAuthn.RPDisplayName = "Memoh"
		cfg.IAM.WebAuthn.RPOrigins = []string{"https://app.memoh.example"}
		cfg.IAM.OTPPepper = config.NewSecret("prod-otp-pepper-minimum-16-chars")
		cfg.IAM.TOTPEncryptionKey = config.NewSecret("prod-totp-encryption-key-32-chars")
		return cfg
	}

	if err := prodBase().ValidateWithOptions(bootstrap.ValidateOptions{EmailOTPEnabled: true}); err != nil {
		t.Fatalf("expected valid prod APIConfig to pass, got: %v", err)
	}

	for name, mutate := range map[string]func(*bootstrap.APIConfig){
		"empty_env":        func(c *bootstrap.APIConfig) { c.Env = "" },
		"invalid_env_caps": func(c *bootstrap.APIConfig) { c.Env = "PRODUCTION" },
		"dev_otp_pepper":   func(c *bootstrap.APIConfig) { c.IAM.OTPPepper = config.NewSecret("dev-otp-pepper-minimum-16-chars") },
		"empty_otp_pepper": func(c *bootstrap.APIConfig) { c.IAM.OTPPepper = config.Secret{} },
		"dev_totp_key": func(c *bootstrap.APIConfig) {
			c.IAM.TOTPEncryptionKey = config.NewSecret("dev-totp-encryption-key-32-chars")
		},
		"empty_totp_key":          func(c *bootstrap.APIConfig) { c.IAM.TOTPEncryptionKey = config.Secret{} },
		"localhost_rpid":          func(c *bootstrap.APIConfig) { c.IAM.WebAuthn.RPID = "localhost" },
		"localhost_rp_origin":     func(c *bootstrap.APIConfig) { c.IAM.WebAuthn.RPOrigins = []string{"https://localhost:3000"} },
		"http_rp_origin":          func(c *bootstrap.APIConfig) { c.IAM.WebAuthn.RPOrigins = []string{"http://app.memoh.example"} },
		"localhost_frontend_url":  func(c *bootstrap.APIConfig) { c.IAM.FrontendBaseURL = "http://localhost:3000" },
		"http_public_base_url":    func(c *bootstrap.APIConfig) { c.IAM.PublicBaseURL = "http://api.memoh.example" },
		"http_admin_base_url":     func(c *bootstrap.APIConfig) { c.IAM.AdminBaseURL = "http://admin-api.memoh.example" },
		"http_frontend_url":       func(c *bootstrap.APIConfig) { c.IAM.FrontendBaseURL = "http://app.memoh.example" },
		"http_admin_frontend_url": func(c *bootstrap.APIConfig) { c.IAM.AdminFrontendBaseURL = "http://admin.memoh.example" },
		"edge_allow_local_http":   func(c *bootstrap.APIConfig) { c.Edge.AllowLocalPlainHTTP = true },
		"redis_tls_disabled":      func(c *bootstrap.APIConfig) { c.Redis.TLSEnabled = false },
		"redis_loopback_addr":     func(c *bootstrap.APIConfig) { c.Redis.Addrs = []string{"127.0.0.1:6379"} },
		"storage_http_endpoint": func(c *bootstrap.APIConfig) {
			c.Storage = storage.Config{
				Endpoint:        "http://minio.memoh.example:9000",
				Bucket:          "prod-assets",
				Region:          "auto",
				AccessKeyID:     "AKIAPRODKEY123456789",
				SecretAccessKey: config.NewSecret("prod-real-secret-value-xyz987"),
			}
		},
		"db_dsn_sslmode_disable": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-secret@db.memoh.example:5432/memoh?sslmode=disable")
		},
		"db_dsn_sslmode_prefer": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-secret@db.memoh.example:5432/memoh?sslmode=prefer")
		},
		"db_dsn_sslmode_omitted": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-secret@db.memoh.example:5432/memoh")
		},
		"db_dsn_dev_password": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("postgres://role_app_tenant:app_tenant_dev@db.memoh.example:5432/memoh?sslmode=require")
		},
		"db_dsn_kv_sslmode_disable": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("host=db.memoh.example user=role_app_tenant password=prod-secret dbname=memoh sslmode=disable")
		},
		"db_dsn_kv_dev_password": func(c *bootstrap.APIConfig) {
			c.DB.DSN = config.NewSecret("host=db.memoh.example user=role_app_tenant password=app_tenant_dev dbname=memoh sslmode=require")
		},
		"admin_db_sslmode_disable": func(c *bootstrap.APIConfig) {
			c.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-secret@db.memoh.example:5432/memoh?sslmode=disable")
		},
		"admin_db_dev_password": func(c *bootstrap.APIConfig) {
			c.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:admin_ro_dev@db.memoh.example:5432/memoh?sslmode=require")
		},
		"admin_rw_db_sslmode_disable": func(c *bootstrap.APIConfig) {
			c.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-secret@db.memoh.example:5432/memoh?sslmode=disable")
		},
		"admin_rw_db_dev_password": func(c *bootstrap.APIConfig) {
			c.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:admin_rw_dev@db.memoh.example:5432/memoh?sslmode=require")
		},
		"bad_notif_app_name":  func(c *bootstrap.APIConfig) { c.Notifications.AppName = "Bad\r\nName" },
		"bad_notif_page_size": func(c *bootstrap.APIConfig) { c.Notifications.DefaultPageSize = 0 },
		"bad_admin_origin":    func(c *bootstrap.APIConfig) { c.IAM.AdminFrontendBaseURL = "https://admin.memoh.example/subpath" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := prodBase()
			mutate(&cfg)
			if err := cfg.ValidateWithOptions(bootstrap.ValidateOptions{EmailOTPEnabled: true}); err == nil {
				t.Fatalf("expected prod validation error for %s", name)
			}
		})
	}

	w := bootstrap.DefaultWorkerProcessConfig()
	w.Env = "prod"
	if err := w.Validate(); err == nil {
		t.Fatal("expected prod WorkerProcessConfig with dev defaults to fail validation")
	}
	w.DB.DSN = config.NewSecret("postgres://role_worker:worker_dev@db.memoh.example:5432/memoh?sslmode=require")
	w.Redis = prodBase().Redis
	w.IAM = prodBase().IAM
	w.Notifications = prodBase().Notifications
	if err := w.Validate(); err == nil {
		t.Fatal("expected prod WorkerProcessConfig with worker_dev password to fail validation")
	}
	w.DB.DSN = config.NewSecret("postgres://role_worker:prod-worker-secret@db.memoh.example:5432/memoh?sslmode=require")
	if err := w.Validate(); err != nil {
		t.Fatalf("expected valid prod WorkerProcessConfig to pass, got: %v", err)
	}

	allCfg := bootstrap.DefaultAllInOneConfig()
	base := prodBase()
	allCfg.Env = base.Env
	allCfg.AdminHTTP = base.AdminHTTP
	allCfg.InternalRPC = base.InternalRPC
	allCfg.DB = base.DB
	allCfg.AdminDB = base.AdminDB
	allCfg.AdminRWDB = base.AdminRWDB
	allCfg.WorkerDB.DSN = config.NewSecret("postgres://role_worker:worker_dev@db.memoh.example:5432/memoh?sslmode=require")
	allCfg.Redis = base.Redis
	allCfg.IAM = base.IAM
	allCfg.Notifications = base.Notifications
	allCfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=require")
	if err := allCfg.Validate(); err == nil {
		t.Fatal("expected prod AllInOneConfig with worker_dev password to fail validation")
	}
	allCfg.WorkerDB.DSN = config.NewSecret("postgres://role_worker:prod-worker-secret@db.memoh.example:5432/memoh?sslmode=require")
	allCfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:migrator_dev@db.memoh.example:5432/memoh?sslmode=require")
	if err := allCfg.Validate(); err == nil {
		t.Fatal("expected prod AllInOneConfig with migrator_dev password to fail validation")
	}
	allCfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=disable")
	if err := allCfg.Validate(); err == nil {
		t.Fatal("expected prod AllInOneConfig with migrator sslmode=disable to fail validation")
	}
	allCfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=require")
	if err := allCfg.Validate(); err != nil {
		t.Fatalf("expected valid prod AllInOneConfig to pass, got: %v", err)
	}
}

func TestDuplicateAndMalformedTeamHeaderReturns400AndIsolatesAdminOrigins(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "local"
	cfg.AdminHTTP.Enabled = true
	cfg.Edge.TrustedOrigins = []string{"https://customer-app.memoh.example"}
	cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
	asm, err := bootstrap.BuildOfflineRoutersAndWorkers(cfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers: %v", err)
	}
	authn := bootstrap.NewPublicAuthenticator(cfg, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	req.Header.Add("X-Memoh-Team-Id", uuid.NewV4().String())
	req.Header.Add("X-Memoh-Team-Id", uuid.NewV4().String())
	_, err = authn.Authenticate(req)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, "auth.invalid_team_header")
	apperrtest.RequireViolation(t, err, "x_memoh_team_id", apperr.ViolationDuplicate)

	emptyReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	emptyReq.Header.Set("X-Memoh-Team-Id", "   ")
	_, err = authn.Authenticate(emptyReq)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, "auth.invalid_team_header")
	apperrtest.RequireViolation(t, err, "x_memoh_team_id", apperr.ViolationRequired)

	badReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	badReq.Header.Set("X-Memoh-Team-Id", "not-a-team-id")
	_, err = authn.Authenticate(badReq)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, "auth.invalid_team_header")
	apperrtest.RequireViolation(t, err, "x_memoh_team_id", apperr.ViolationInvalidFormat)

	servers := bootstrap.NewHTTPServers(cfg, asm, nil)
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	adminSrv.Start()

	preflightReq, err := http.NewRequestWithContext(t.Context(), http.MethodOptions, adminSrv.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	preflightReq.Header.Set("Origin", "https://admin.memoh.example")
	preflightReq.Header.Set("Access-Control-Request-Method", http.MethodPost)
	resp, err := adminSrv.Client().Do(preflightReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://admin.memoh.example" {
		t.Fatalf("expected admin trusted origin CORS header, got %q", got)
	}

	// Customer trusted origins from cfg.Edge.TrustedOrigins MUST NOT leak onto the isolated :18081 admin listener.
	customerOriginReq, err := http.NewRequestWithContext(t.Context(), http.MethodOptions, adminSrv.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	customerOriginReq.Header.Set("Origin", "https://customer-app.memoh.example")
	customerOriginReq.Header.Set("Access-Control-Request-Method", http.MethodPost)
	customerResp, err := adminSrv.Client().Do(customerOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = customerResp.Body.Close()
	if got := customerResp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("customer origin leaked onto admin :18081 CORS header: got %q", got)
	}
}

func TestBootstrapInternalSiteAndNotificationStaffRoutes(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.AdminHTTP.Enabled = true
	cfg.InternalRPC.Enabled = true
	asm, err := bootstrap.BuildOfflineRoutersAndWorkers(cfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers: %v", err)
	}

	rule, ok := asm.PublicRegistrar.RuleForProcedure(sitev1connect.SiteServiceGetSiteMetaProcedure)
	if !ok || rule.Plane != commonv1.Plane_PLANE_CUSTOMER || rule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC || rule.Permission != "" {
		t.Errorf("public rule GetSiteMeta = (%+v, ok=%v), want PLANE_CUSTOMER AUTH_REQUIREMENT_PUBLIC", rule, ok)
	}

	intRule, ok := asm.InternalRegistrar.RuleForProcedure(iamauthzv1connect.AuthzServiceResolveAccessProcedure)
	if !ok || intRule.Plane != commonv1.Plane_PLANE_INTERNAL || intRule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
		t.Errorf("internal rule ResolveAccess = (%+v, ok=%v), want PLANE_INTERNAL AUTH_REQUIREMENT_REQUIRED", intRule, ok)
	}

	wantAdmin := map[string]authctx.Permission{
		iamadminv1connect.TeamServiceGetTeamProcedure:                authctx.StaffReadOnly,
		iamadminv1connect.TeamServiceSuspendTeamProcedure:            iampub.PermStaffWrite,
		iamadminv1connect.TeamServiceUnsuspendTeamProcedure:          iampub.PermStaffWrite,
		iamadminv1connect.AccountServiceSuspendUserProcedure:         iampub.PermStaffWrite,
		iamadminv1connect.AccountServiceUnsuspendUserProcedure:       iampub.PermStaffWrite,
		iamadminv1connect.AccountServiceRevokeUserSessionsProcedure:  iampub.PermStaffWrite,
		iamadminv1connect.AuthServiceListAuthSecurityEventsProcedure: authctx.StaffReadOnly,
	}
	for proc, wantPerm := range wantAdmin {
		r, found := asm.AdminRegistrar.RuleForProcedure(proc)
		if !found || r.Plane != commonv1.Plane_PLANE_STAFF || r.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED || r.Permission != wantPerm {
			t.Errorf("admin rule %s = (%+v, ok=%v), want (PLANE_STAFF, REQUIRED, %s)", proc, r, found, wantPerm)
		}
	}
	for _, proc := range asm.AdminRegistrar.Procedures() {
		if strings.HasPrefix(proc.Procedure, "/memoh.notifications.") {
			t.Errorf("OSS notifications must not mount staff admin procedure %s", proc.Procedure)
		}
	}
	notifRule, ok := asm.PublicRegistrar.RuleForProcedure(notificationsv1connect.NotificationServiceGetPreferencesProcedure)
	if !ok || notifRule.Plane != commonv1.Plane_PLANE_CUSTOMER || notifRule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
		t.Errorf("public rule GetPreferences = (%+v, ok=%v), want PLANE_CUSTOMER AUTH_REQUIREMENT_REQUIRED", notifRule, ok)
	}
}

func TestNewHTTPServersReflectionAndPprofConfigDriven(t *testing.T) {
	t.Parallel()

	// Default config even in env=local MUST keep reflection disabled (404) and pprof nil.
	offCfg := bootstrap.DefaultAPIConfig()
	offCfg.Env = "local"
	offCfg.AdminHTTP.Enabled = true
	offCfg.InternalRPC.Enabled = true
	offAsm, err := bootstrap.BuildOfflineRoutersAndWorkers(offCfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers(off): %v", err)
	}
	t.Cleanup(func() { _ = offAsm.Close() })
	offServers := bootstrap.NewHTTPServers(offCfg, offAsm, nil)
	if offServers.Pprof != nil {
		t.Fatal("expected Pprof server to be nil when Diagnostics.PprofEnabled=false")
	}
	for name, rt := range map[string]*httpkit.Router{
		"public":   offAsm.PublicRouter,
		"admin":    offAsm.AdminRouter,
		"internal": offAsm.InternalRouter,
	} {
		srv := httptest.NewTestServer(t, rt)
		srv.EnableHTTP2 = true
		req, reqErr := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://example.com/"+grpcreflect.ReflectV1ServiceName+"/ServerReflectionInfo",
			nil,
		)
		if reqErr != nil {
			t.Fatalf("%s reflection request: %v", name, reqErr)
		}
		req.Header.Set(httpkit.HeaderContentType, "application/grpc")
		resp, doErr := srv.Client().Do(req)
		if doErr != nil {
			t.Fatalf("%s reflection POST: %v", name, doErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s reflection disabled status = %d, want 404", name, resp.StatusCode)
		}
	}

	// Explicit config enables reflection v1 on public/admin/internal and mounts dedicated pprof server.
	onCfg := bootstrap.DefaultAPIConfig()
	onCfg.Env = "local"
	onCfg.AdminHTTP.Enabled = true
	onCfg.InternalRPC.Enabled = true
	onCfg.PublicHTTP.GRPCReflectionEnabled = true
	onCfg.AdminHTTP.GRPCReflectionEnabled = true
	onCfg.InternalRPC.HTTP.GRPCReflectionEnabled = true
	onCfg.Diagnostics.PprofEnabled = true
	onCfg.Diagnostics.PprofAddr = "127.0.0.1:6060"
	onAsm, err := bootstrap.BuildOfflineRoutersAndWorkers(onCfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers(on): %v", err)
	}
	t.Cleanup(func() { _ = onAsm.Close() })

	onServers := bootstrap.NewHTTPServers(onCfg, onAsm, nil)
	if onServers.Pprof == nil {
		t.Fatal("expected Pprof server to be constructed when Diagnostics.PprofEnabled=true")
	}
	pprofSrv := httptest.NewTestServer(t, onServers.Pprof.Handler)
	pprofSrv.Start()
	pprofReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, pprofSrv.URL+"/debug/pprof/", nil)
	if err != nil {
		t.Fatalf("pprof request: %v", err)
	}
	pprofResp, err := pprofSrv.Client().Do(pprofReq)
	if err != nil {
		t.Fatalf("pprof GET: %v", err)
	}
	_ = pprofResp.Body.Close()
	if pprofResp.StatusCode != http.StatusOK {
		t.Fatalf("pprof GET status = %d, want 200", pprofResp.StatusCode)
	}

	checks := []struct {
		name        string
		router      *httpkit.Router
		wantService protoreflect.FullName
	}{
		{name: "public", router: onAsm.PublicRouter, wantService: "memoh.site.v1.SiteService"},
		{name: "admin", router: onAsm.AdminRouter, wantService: "memoh.iam.admin.v1.StaffService"},
		{name: "internal", router: onAsm.InternalRouter, wantService: "memoh.iam.authz.v1.AuthzService"},
	}
	for _, tc := range checks {
		srv := httptest.NewTestServer(t, tc.router)
		srv.EnableHTTP2 = true
		client := grpcreflect.NewClient(rpckit.NewClient(srv.Client(), "https://example.com", connecthttp.WithGRPC()))
		stream := client.NewStream(t.Context())
		names, listErr := stream.ListServices()
		if listErr != nil {
			t.Fatalf("%s reflection ListServices failed: %v", tc.name, listErr)
		}
		if closeErr := stream.Close(); closeErr != nil {
			t.Fatalf("%s reflection stream.Close failed: %v", tc.name, closeErr)
		}
		if !slices.Contains(names, tc.wantService) {
			t.Fatalf("%s reflection ListServices = %v, want to contain %s", tc.name, names, tc.wantService)
		}
	}
}

func (s *stubWorkerCloser) Close() error {
	s.closed.Add(1)
	return nil
}

func TestAssembleWorkersReturnsClosableAssemblyWithoutDuplicateStateGauges(t *testing.T) {
	t.Parallel()

	var nilWA *bootstrap.WorkerAssembly
	if err := nilWA.Close(); err != nil {
		t.Fatalf("nil WorkerAssembly.Close failed: %v", err)
	}

	prov := telemetrytest.NewProviders(t)

	asm, err := bootstrap.AssembleWithExtension(
		bootstrap.DefaultAPIConfig(),
		bootstrap.InfraDeps{MeterProvider: prov.MeterProvider},
		bootstrap.Extension{},
	)
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}

	closer := &stubWorkerCloser{}
	wa, err := bootstrap.AssembleWorkersWithExtension(
		bootstrap.InfraDeps{MeterProvider: prov.MeterProvider},
		bootstrap.Extension{Modules: []any{closer}},
	)
	if err != nil {
		t.Fatalf("AssembleWorkersWithExtension: %v", err)
	}
	if wa == nil || wa.Registry == nil {
		t.Fatal("expected non-nil WorkerAssembly and Registry")
	}
	if wa.Registry.Queues()[bootstrap.DomainEventsQueue] <= 0 {
		t.Fatalf("expected queue %q registered on WorkerAssembly.Registry, got %v", bootstrap.DomainEventsQueue, wa.Registry.Queues())
	}

	// Closing the API assembly while WorkerAssembly is still open must leave zero observable state gauges
	// on the shared MeterProvider (proving worker assembly does not double-register state gauges).
	if err := asm.Close(); err != nil {
		t.Fatalf("asm.Close: %v", err)
	}
	for _, gaugeName := range []string{
		"iam.waitlist.entries",
		"iam.waitlist.oldest_waiting_age_seconds",
		"iam.teams.count",
	} {
		if prov.HasMetric(t, gaugeName) {
			t.Fatalf("unexpected duplicate state gauge %s registered by WorkerAssembly", gaugeName)
		}
	}

	// Closing WorkerAssembly releases container-owned extension modules cleanly.
	if err := wa.Close(); err != nil {
		t.Fatalf("wa.Close: %v", err)
	}
	if got := closer.closed.Load(); got != 1 {
		t.Fatalf("extension module Close calls = %d, want 1", got)
	}
}

func TestBuildOverlayCanAttachNotificationsPreferenceHook(t *testing.T) {
	t.Parallel()

	const customChannel notifpub.Channel = "push"
	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "local"
	cfg.Edge.AllowLocalPlainHTTP = true

	var hookRegistered bool
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{
		Notifications: notifspi.Extension{
			ExtraChannels: []notifspi.PreferenceChannel{{
				Channel:        customChannel,
				DefaultEnabled: true,
			}},
		},
		BuildOverlay: func(rt bootstrap.CoreRuntime) bootstrap.Extension {
			if rt.Notifications == nil {
				t.Error("expected CoreRuntime.Notifications to be non-nil")
				return bootstrap.Extension{}
			}
			if hookErr := rt.Notifications.RegisterPreferenceHook(customChannel, func(context.Context, notifspi.PreferenceChangeEvent) error {
				return nil
			}); hookErr != nil {
				t.Errorf("RegisterPreferenceHook failed: %v", hookErr)
			} else {
				hookRegistered = true
			}
			return bootstrap.Extension{}
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	if !hookRegistered {
		t.Fatal("expected BuildOverlay to attach preference hook on CoreRuntime.Notifications")
	}
	if _, ok := asm.Notifications.ChannelRegistry().Lookup(customChannel); !ok {
		t.Fatalf("expected custom channel %q registered on assembly Notifications module", customChannel)
	}
}

func TestResolveCoreInfraDoesNotDowngradeAdminWriterToTenantPool(t *testing.T) {
	t.Parallel()

	tenantPool := &db.Pool{}
	var observedWithoutAdminRW bootstrap.CoreRuntime
	asmWithoutAdminRW, err := bootstrap.AssembleWithExtension(
		bootstrap.DefaultAPIConfig(),
		bootstrap.InfraDeps{Pool: tenantPool, AdminRWPool: nil},
		bootstrap.Extension{
			BuildOverlay: func(rt bootstrap.CoreRuntime) bootstrap.Extension {
				observedWithoutAdminRW = rt
				return bootstrap.Extension{}
			},
		},
	)
	if err != nil {
		t.Fatalf("AssembleWithExtension(without AdminRWPool): %v", err)
	}
	t.Cleanup(func() { _ = asmWithoutAdminRW.Close() })

	if observedWithoutAdminRW.Pool != tenantPool {
		t.Fatalf("CoreRuntime.Pool = %p, want %p", observedWithoutAdminRW.Pool, tenantPool)
	}
	if observedWithoutAdminRW.AdminWriter != nil {
		t.Fatalf("CoreRuntime.AdminWriter = %v, want nil when AdminRWPool is omitted", observedWithoutAdminRW.AdminWriter)
	}
	if observedWithoutAdminRW.AdminReader != nil {
		t.Fatalf("CoreRuntime.AdminReader = %v, want nil when AdminROPool is omitted", observedWithoutAdminRW.AdminReader)
	}

	adminRWPool := &db.Pool{}
	var observedWithAdminRW bootstrap.CoreRuntime
	asmWithAdminRW, err := bootstrap.AssembleWithExtension(
		bootstrap.DefaultAPIConfig(),
		bootstrap.InfraDeps{Pool: tenantPool, AdminRWPool: adminRWPool},
		bootstrap.Extension{
			BuildOverlay: func(rt bootstrap.CoreRuntime) bootstrap.Extension {
				observedWithAdminRW = rt
				return bootstrap.Extension{}
			},
		},
	)
	if err != nil {
		t.Fatalf("AssembleWithExtension(with AdminRWPool): %v", err)
	}
	t.Cleanup(func() { _ = asmWithAdminRW.Close() })

	if observedWithAdminRW.AdminWriter != adminRWPool {
		t.Fatalf("CoreRuntime.AdminWriter = %v, want %p when AdminRWPool is provided", observedWithAdminRW.AdminWriter, adminRWPool)
	}
}

func TestNewHTTPServersPropagatesAssemblyTelemetryProviders(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)
	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "test"
	cfg.Edge.AllowLocalPlainHTTP = true

	asm, err := bootstrap.Assemble(cfg, bootstrap.InfraDeps{
		MeterProvider:  prov.MeterProvider,
		TracerProvider: prov.TracerProvider,
	})
	if err != nil {
		t.Fatalf("Assemble failed: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	servers := bootstrap.NewHTTPServers(cfg, asm, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/memoh.site.v1.SiteService/GetSiteMeta", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	servers.Public.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GetSiteMeta status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if len(prov.Spans()) == 0 {
		t.Fatal("expected NewHTTPServers Public EdgeMiddleware to emit server span to Assembly TracerProvider")
	}
	if !prov.HasMetric(t, "http.server.request.duration") {
		t.Fatal("expected NewHTTPServers Public EdgeMiddleware to emit http.server.request.duration to Assembly MeterProvider")
	}
}

func TestPublicAuthenticatorSingleTenantImplicitAndForeignTeamGuard(t *testing.T) {
	t.Parallel()

	defaultTeam := uuid.NewV7()
	foreignTeam := uuid.NewV7()
	actorID := uuid.NewV7()
	validSession := strings.Repeat("S", iampub.SessionTokenLength)

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "production"
	cfg.IAM.Tenancy.Mode = iampub.TenancyModeSingle

	initialized := true
	var observedReq iampub.CredentialRequest
	resolver := credentialResolverFunc(func(_ context.Context, in iampub.CredentialRequest) (authctx.AuthContext, error) {
		observedReq = in
		if in.Token != validSession {
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, authctx.CodeInvalidToken, "invalid session")
		}
		ac := authctx.AuthContext{
			Plane:          authctx.PlaneCustomer,
			ActorID:        actorID,
			CredentialKind: authctx.CredentialSession,
			Permissions:    []authctx.Permission{authctx.SelfRead},
		}
		if in.TeamSupplied && in.TeamID == defaultTeam {
			ac.TeamID = defaultTeam
			ac.Permissions = append(ac.Permissions, iampub.PermTeamRead)
		}
		return ac, nil
	})
	authn := bootstrap.NewPublicAuthenticator(cfg, resolver, bootstrap.WithDefaultTeamResolver(func(context.Context) (uuid.UUID, bool, error) {
		return defaultTeam, initialized, nil
	}))

	// 1. Omitted X-Memoh-Team-ID resolves defaultTeam and sends TeamSupplied=true through CredentialResolver (FORCE RLS path).
	reqOmitted := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	reqOmitted.Header.Set("Cookie", "__Host-memoh_sid="+validSession)
	ac, err := authn.Authenticate(reqOmitted)
	if err != nil {
		t.Fatalf("Authenticate(omitted team header) failed: %v", err)
	}
	if !observedReq.TeamSupplied || observedReq.TeamID != defaultTeam || ac.TeamID != defaultTeam {
		t.Fatalf("expected implicit defaultTeam=%s, observed=%+v ac=%+v", defaultTeam, observedReq, ac)
	}

	// 2. Explicit matching X-Memoh-Team-ID succeeds cleanly.
	reqMatching := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	reqMatching.Header.Set("Cookie", "__Host-memoh_sid="+validSession)
	reqMatching.Header.Set(httpkit.DefaultTeamHeader, iampub.TeamIDFromUUID(defaultTeam).String())
	acMatch, err := authn.Authenticate(reqMatching)
	if err != nil || acMatch.TeamID != defaultTeam {
		t.Fatalf("Authenticate(matching team header) = (%+v, %v), want TeamID=%s", acMatch, err, defaultTeam)
	}

	// 3. Explicit foreign X-Memoh-Team-ID returns PermissionDenied (zero RLS bypass).
	reqForeign := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	reqForeign.Header.Set("Cookie", "__Host-memoh_sid="+validSession)
	reqForeign.Header.Set(httpkit.DefaultTeamHeader, iampub.TeamIDFromUUID(foreignTeam).String())
	_, err = authn.Authenticate(reqForeign)
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok || ae.Kind != apperr.KindPermissionDenied {
		t.Fatalf("expected PermissionDenied for foreign team header in single_tenant, got %v", err)
	}

	// 4. Stale/invalid cookie + foreign X-Memoh-Team-ID returns Unauthenticated (no workspace existence oracle).
	reqStaleForeign := httptest.NewRequestWithContext(t.Context(), http.MethodPost, iamv1connect.TeamServiceGetCurrentTeamProcedure, nil)
	reqStaleForeign.Header.Set("Cookie", "__Host-memoh_sid="+strings.Repeat("Z", iampub.SessionTokenLength))
	reqStaleForeign.Header.Set(httpkit.DefaultTeamHeader, iampub.TeamIDFromUUID(foreignTeam).String())
	_, err = authn.Authenticate(reqStaleForeign)
	aeStale, ok := errors.AsType[*apperr.Error](err)
	if !ok || aeStale.Kind != apperr.KindUnauthenticated {
		t.Fatalf("expected Unauthenticated for invalid cookie + foreign team header, got %v", err)
	}

	// 5. Before initialization (initialized=false), omitted header resolves account-only; explicit header fails PermissionDenied.
	initialized = false
	acPreInit, err := authn.Authenticate(reqOmitted)
	if err != nil || acPreInit.TeamID != uuid.Nil() {
		t.Fatalf("pre-init omitted header = (%+v, %v), want nil TeamID", acPreInit, err)
	}
	_, err = authn.Authenticate(reqMatching)
	aePreInit, ok := errors.AsType[*apperr.Error](err)
	if !ok || aePreInit.Kind != apperr.KindPermissionDenied {
		t.Fatalf("expected PermissionDenied for explicit team header before single-tenant init, got %v", err)
	}
}

func TestAssembleFailsFastWhenZeroPrimaryAuthMethodsEnabled(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.IAM.LocalPassword.Enabled = false
	// Passkey alone cannot register user #1, so zero primary auth methods must fail fast.
	cfg.IAM.WebAuthn = iam.WebAuthnConfig{
		RPID:          "localhost",
		RPDisplayName: "Memoh",
		RPOrigins:     []string{"http://localhost:3000"},
	}
	if _, err := bootstrap.Assemble(cfg, bootstrap.InfraDeps{}); err == nil {
		t.Fatal("expected Assemble to fail fast when zero primary auth methods are enabled")
	}
}
