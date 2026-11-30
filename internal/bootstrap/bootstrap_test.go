package bootstrap_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	auditpub "github.com/felinics/memoh/v2/domains/audit/public"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	"github.com/felinics/memoh/v2/internal/bootstrap"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// reValidOperationID matches stable lowerCamelCase ("streamLLMRelay") or kebab-case ("webhook-stripe") IDs.
var reValidOperationID = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*(-[a-z0-9]+)*$`)

func TestOfflineRouterRegistrarAndWorkerContracts(t *testing.T) {
	t.Parallel()

	asm := bootstrap.BuildOfflineRoutersAndWorkers(bootstrap.DefaultAPIConfig())

	if err := asm.PublicRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("PublicRegistrar.ValidateAllAnnotated() failed: %v", err)
	}
	if err := asm.AdminRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("AdminRegistrar.ValidateAllAnnotated() failed: %v", err)
	}
	if err := asm.InternalRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("InternalRegistrar.ValidateAllAnnotated() failed: %v", err)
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
	wantFanoutKind := (events.FanoutJobArgs{}).Kind()
	if !slices.Contains(asm.Workers.Kinds(), wantFanoutKind) {
		t.Fatalf("expected worker kind %q registered on Workers, got %v", wantFanoutKind, asm.Workers.Kinds())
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
			t.Errorf("[%s] procedure %s is missing valid (common.v1.method_auth) annotation", regName, p.Procedure)
		}
		if seenProc[p.Procedure] {
			t.Errorf("[%s] duplicate procedure %q", regName, p.Procedure)
		}
		seenProc[p.Procedure] = true

		if strings.TrimSpace(string(p.Permission)) == "" {
			t.Errorf("[%s] procedure %s has empty permission", regName, p.Procedure)
		}

		if requireStaff {
			if p.Plane != commonv1.Plane_PLANE_STAFF {
				t.Errorf("[%s] admin procedure %s must declare PLANE_STAFF, got %v", regName, p.Procedure, p.Plane)
			}
			if !strings.HasPrefix(string(p.Permission), "staff:") {
				t.Errorf("[%s] admin procedure %s must require staff:* permission, got %q", regName, p.Procedure, p.Permission)
			}
		} else if p.Plane != commonv1.Plane_PLANE_PUBLIC && p.Plane != commonv1.Plane_PLANE_CUSTOMER {
			t.Errorf("[%s] public registrar procedure %s must declare PLANE_PUBLIC or PLANE_CUSTOMER, got %v", regName, p.Procedure, p.Plane)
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
			permStr := string(rt.Permission)
			if rt.Permission != authctx.StaffReadOnly && !strings.HasPrefix(permStr, "staff:") {
				t.Errorf("[%s] admin route %s (%s) must require staff:* permission, got %q", routerName, key, rt.OperationID, rt.Permission)
			}
		}
	}
}

func TestGlobalDomainErrorCodeUniqueness(t *testing.T) {
	t.Parallel()

	// 1. Explicit compile-time verification of exported domain error constants.
	explicitCodes := []string{
		auditpub.CodeInvalidInput,
		auditpub.CodeNotFound,
		auditpub.CodePersistFailed,
		auditpub.CodeQueryFailed,
		iampub.CodeInvalidInput,
		iampub.CodeEmailTaken,
		iampub.CodeTeamSlugTaken,
		iampub.CodeTeamNotFound,
		iampub.CodeUserNotFound,
		iampub.CodeMemberAlreadyExists,
		iampub.CodeFreeTeamLimitReached,
		iampub.CodeRegistrationDisabled,
		iampub.CodeStoreFailed,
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

	// 2. AST scan across all domains/*/public/errors.go (excluding _template) so future domains are automatically guarded.
	domainsDir := filepath.Join("..", "..", "domains")
	entries, err := os.ReadDir(domainsDir)
	if err != nil {
		t.Fatalf("read domains dir: %v", err)
	}

	seenAST := make(map[string]string)
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "_template" || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		errFile := filepath.Join(domainsDir, entry.Name(), "public", "errors.go")
		if _, statErr := os.Stat(errFile); os.IsNotExist(statErr) {
			continue
		}
		fset := token.NewFileSet()
		parsed, parseErr := parser.ParseFile(fset, errFile, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", errFile, parseErr)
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
						t.Fatalf("unquote %s in %s: %v", name.Name, errFile, unqErr)
					}
					if prevDomain, dup := seenAST[val]; dup {
						t.Errorf("duplicate error code %q declared in both %s and %s", val, prevDomain, entry.Name())
					}
					seenAST[val] = entry.Name()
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

	configsDir := filepath.Join("..", "..", "deploy", "dev", "configs")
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
			if cfg.Migrator.DSN.IsEmpty() {
				t.Fatal("expected non-empty migrator DSN in oss.yaml")
			}
			return nil
		},
		"base.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultAllInOneConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.Migrator.DSN.IsEmpty() {
				t.Fatal("expected non-empty migrator DSN in base.yaml")
			}
			return nil
		},
		"api.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultAPIConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.PublicHTTP.Addr != ":18080" || cfg.AdminHTTP.Addr != ":18081" || cfg.InternalRPC.HTTP.Addr != ":19090" {
				t.Fatalf("unexpected listener addrs in api.yaml: %+v", cfg)
			}
			return nil
		},
		"worker.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultWorkerProcessConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.ProbeHTTP.Addr != ":18090" {
				t.Fatalf("unexpected probe_http.addr in worker.yaml: %q", cfg.ProbeHTTP.Addr)
			}
			return nil
		},
		"llm-relay.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultRelayConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.HTTP.WriteTimeout != 0 {
				t.Fatalf("expected WriteTimeout==0 in llm-relay.yaml, got %v", cfg.HTTP.WriteTimeout)
			}
			return nil
		},
		"sandbox-gateway.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultSandboxGatewayConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if !strings.HasPrefix(cfg.PreviewRootDomain, ".") {
				t.Fatalf("expected leading dot on PreviewRootDomain, got %q", cfg.PreviewRootDomain)
			}
			return nil
		},
		"tunnel-gateway.yaml": func(p string) error {
			cfg, loadErr := config.Load(bootstrap.DefaultTunnelGatewayConfig(), []string{p}, "")
			if loadErr != nil {
				return loadErr
			}
			if cfg.PublicHTTP.WriteTimeout != 0 {
				t.Fatalf("expected WriteTimeout==0 in tunnel-gateway.yaml, got %v", cfg.PublicHTTP.WriteTimeout)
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

	// Least-privilege separation check: loading base.yaml (containing migrator & worker sections)
	// into APIConfig, WorkerProcessConfig, or RelayConfig MUST fail fast via ErrorUnused!
	basePath := filepath.Join(configsDir, "base.yaml")
	if _, err := config.Load(bootstrap.DefaultAPIConfig(), []string{basePath}, ""); err == nil {
		t.Fatal("expected APIConfig to reject migrator/worker keys in base.yaml via ErrorUnused")
	}
	if _, err := config.Load(bootstrap.DefaultWorkerProcessConfig(), []string{basePath}, ""); err == nil {
		t.Fatal("expected WorkerProcessConfig to reject API/migrator keys in base.yaml via ErrorUnused")
	}
	if _, err := config.Load(bootstrap.DefaultRelayConfig(), []string{basePath}, ""); err == nil {
		t.Fatal("expected RelayConfig to reject DB/Redis keys in base.yaml via ErrorUnused")
	}
}

func TestAuthenticatorsEnforcePlaneBoundariesAndEnvGuard(t *testing.T) {
	t.Parallel()

	devCfg := bootstrap.DefaultAPIConfig()
	devCfg.Env = "local"
	pubAuth := bootstrap.NewPublicAuthenticator(devCfg, nil)
	adminAuth := bootstrap.NewAdminAuthenticator(devCfg, nil)

	const (
		actorUUID = "01950000-0000-7000-8000-000000000001"
		teamUUID  = "01950000-0000-7000-8000-000000000010"
	)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/iam.v1.IAMService/GetCurrentTeam", nil)
	req.Header.Set("Authorization", "Bearer dev:"+actorUUID+":"+teamUUID+":OWNER")
	ac, err := pubAuth.Authenticate(req)
	if err != nil {
		t.Fatalf("dev customer token failed: %v", err)
	}
	if ac.Plane != authctx.PlaneCustomer || ac.TeamID.String() != teamUUID {
		t.Fatalf("unexpected customer AuthContext: %+v", ac)
	}

	// Dev token must be rejected in prod environment!
	prodCfg := devCfg
	prodCfg.Env = "prod"
	prodPubAuth := bootstrap.NewPublicAuthenticator(prodCfg, nil)
	if _, err := prodPubAuth.Authenticate(req); err == nil {
		t.Fatal("expected dev token to fail closed when env=prod")
	}

	// Staff dev token works on admin plane in local, fails on public plane.
	staffReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/iam.v1.AdminIAMService/ListUsers", nil)
	staffReq.Header.Set("Authorization", "Bearer dev-staff:"+actorUUID+":SUPPORT")
	staffAC, err := adminAuth.Authenticate(staffReq)
	if err != nil || staffAC.Plane != authctx.PlaneStaff {
		t.Fatalf("expected PlaneStaff on admin plane, got %+v, err=%v", staffAC, err)
	}
	if _, err := pubAuth.Authenticate(staffReq); err == nil {
		t.Fatal("expected staff token to be rejected on public plane")
	}
}
