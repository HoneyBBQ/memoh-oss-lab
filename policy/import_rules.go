package policy

import (
	"fmt"
	"go/ast"
	"path"
	"strconv"
	"strings"
)

const (
	googleUUIDImportPath            = "github.com/google/uuid"
	structPBImportPath              = "google.golang.org/protobuf/types/known/structpb"
	legacyJSONImportPath            = "encoding/json"
	pgxImportPath                   = "github.com/jackc/pgx/v5"
	connectImportPath               = "connectrpc.com/connect"
	dbImportPath                    = modulePath + "/kernel/db"
	httpkitImportPath               = modulePath + "/kernel/httpkit"
	otelMetricImportPath            = "go.opentelemetry.io/otel/metric"
	webauthnImportPath              = "github.com/go-webauthn/webauthn"
	riverImportPath                 = "github.com/riverqueue/river"
	ruleNoRawRiver                  = "rule_no_raw_river"
	ruleBannedImport                = "rule4_banned_import"
	ruleSPIImport                   = "rule4_spi_import"
	ruleServiceRootNoFiles          = "rule_a_service_root_no_files"
	ruleServiceNoConfig             = "rule_b_service_no_config"
	ruleIntegrationTestOnly         = "rule_integration_test_only"
	ruleDomainRootNoInternalExports = "rule_g_domain_root_no_internal_exports"
	ruleCrossDomainDBTx             = "rule5_no_cross_domain_db_tx"
)

var forbiddenCrossDomainDBTypes = map[string]bool{
	"Tx":                true,
	"GlobalTx":          true,
	"WriteTx":           true,
	"Reader":            true,
	"GlobalReader":      true,
	"GlobalExec":        true,
	"ScopedReader":      true,
	"GlobalHandle":      true,
	"Pool":              true,
	"TeamTransactor":    true,
	"GlobalTransactor":  true,
	"GlobalReadRunner":  true,
	"ActorReadRunner":   true,
	"Transactor":        true,
	"SystemReadRunner":  true,
	"CrossTenantReader": true,
}

// --- Rule 4: kernel/db/raw strict import allowlist, SPI imports & banned imports ---

func checkRule4BannedImports(pf parsedGoFile) []Violation {
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		switch {
		case packageWithin(pkgPath, googleUUIDImportPath):
			out = append(out, Violation{
				Rule:    ruleBannedImport,
				File:    pf.relPath,
				Line:    pf.fset.Position(imp.Pos()).Line,
				Message: fmt.Sprintf("package must not import %q (use Go 1.27 stdlib uuid or kernel/typeid)", pkgPath),
			})
		case packageWithin(pkgPath, structPBImportPath):
			out = append(out, Violation{
				Rule:    ruleBannedImport,
				File:    pf.relPath,
				Line:    pf.fset.Position(imp.Pos()).Line,
				Message: fmt.Sprintf("package must not import %q (use typed Protobuf oneof or bytes)", pkgPath),
			})
		case pkgPath == legacyJSONImportPath:
			out = append(out, Violation{
				Rule:    ruleBannedImport,
				File:    pf.relPath,
				Line:    pf.fset.Position(imp.Pos()).Line,
				Message: fmt.Sprintf("package must not import v1 %q (use Go 1.27 encoding/json/v2 and encoding/json/jsontext)", pkgPath),
			})
		}
	}
	return out
}

func checkRule4RawImportAllowlist(pf parsedGoFile) []Violation {
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || pkgPath != rawImportPath {
			continue
		}
		if !isAllowedRawImporter(pf.relDir) {
			pos := pf.fset.Position(imp.Pos())
			out = append(out, Violation{
				Rule:    "rule4_db_raw_allowlist",
				File:    pf.relPath,
				Line:    pos.Line,
				Message: fmt.Sprintf("package dir %q is not allowed to import %q", pf.relDir, rawImportPath),
			})
		}
	}
	return out
}

func isAllowedRawImporter(relDir string) bool {
	switch relDir {
	case "kernel/db", "kernel/db/raw", "kernel/db/dbtest", "kernel/jobs", "kernel/events":
		return true
	}
	parts := strings.Split(relDir, "/")
	return len(parts) == 4 && parts[0] == "domains" && parts[1] != "" && parts[2] == "internal" && parts[3] == "store"
}

func checkRuleNoRawRiver(pf parsedGoFile, rules Rules) []Violation {
	if isAllowedRiverImporter(pf.relDir, rules.Module) {
		return nil
	}
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !packageWithin(pkgPath, riverImportPath) {
			continue
		}
		out = append(out, Violation{
			Rule:    ruleNoRawRiver,
			File:    pf.relPath,
			Line:    pf.fset.Position(imp.Pos()).Line,
			Message: fmt.Sprintf("package %q must not import %q directly (use kernel/jobs facade instead)", pf.relDir, pkgPath),
		})
	}
	return out
}

func isAllowedRiverImporter(relDir, module string) bool {
	if module != modulePath {
		return false
	}
	return relDir == "kernel/jobs" || strings.HasPrefix(relDir, "kernel/jobs/")
}

func checkRule4SPIImports(pf parsedGoFile, rules Rules) []Violation {
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		targetOwner, subPkg, isDomainPkg := domainTargetFromImportPath(pkgPath, rules)
		if !isDomainPkg || !isSPISubpkg(subPkg) {
			continue
		}
		if isAllowedSPIImporter(pf, targetOwner, rules) {
			continue
		}
		out = append(out, Violation{
			Rule:    ruleSPIImport,
			File:    pf.relPath,
			Line:    pf.fset.Position(imp.Pos()).Line,
			Message: fmt.Sprintf("package %q is not allowed to import domain SPI %q", pf.relDir, pkgPath),
		})
	}
	return out
}

func isAllowedSPIImporter(pf parsedGoFile, targetOwner string, rules Rules) bool {
	if owner, _, isDomain := domainRelPathFromFile(pf.relPath, rules.Module); isDomain && owner == targetOwner {
		return true
	}
	if isBootstrapDir(pf.relDir) {
		if rules.isHostModule() {
			return true
		}
		return strings.HasPrefix(targetOwner, modulePath+"/domains/")
	}
	if rules.isHostModule() && strings.HasPrefix(targetOwner, modulePath+"/domains/") {
		return strings.HasPrefix(pf.relPath, "domains/")
	}
	return false
}

func isBootstrapDir(relDir string) bool {
	return relDir == "bootstrap" || strings.HasPrefix(relDir, "bootstrap/")
}

func checkRule4CrossDomainImports(pf parsedGoFile, rules Rules) []Violation {
	ownerKey, _, ok := domainRelPathFromFile(pf.relPath, rules.Module)
	if !ok {
		return nil
	}

	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		targetOwner, subPkg, isDomainPkg := domainTargetFromImportPath(pkgPath, rules)
		if !isDomainPkg || targetOwner == ownerKey {
			continue
		}
		if subPkg == publicSubpkgName || strings.HasPrefix(subPkg, publicSubpkgName+"/") || isSPISubpkg(subPkg) {
			continue
		}
		pos := pf.fset.Position(imp.Pos())
		out = append(out, Violation{
			Rule:    "rule4_cross_domain_import",
			File:    pf.relPath,
			Line:    pos.Line,
			Message: fmt.Sprintf("domain %q must only import peer domain %q via its public/ package, got %q", ownerKey, targetOwner, pkgPath),
		})
	}
	return out
}

func domainRelPathFromFile(relPath, module string) (string, string, bool) {
	rest, found := strings.CutPrefix(relPath, "domains/")
	domain, rel, hasSlash := strings.Cut(rest, "/")
	if !found || !hasSlash || domain == "" || rel == "" {
		return "", "", false
	}
	return module + "/domains/" + domain, rel, true
}

func domainTargetFromImportPath(pkgPath string, rules Rules) (string, string, bool) {
	for _, mod := range rules.domainModulePrefixes() {
		prefix := mod + "/domains/"
		if rest, found := strings.CutPrefix(pkgPath, prefix); found && rest != "" {
			domain, subPkg, _ := strings.Cut(rest, "/")
			return prefix + domain, subPkg, true
		}
	}
	return "", "", false
}

func isSPISubpkg(subPkg string) bool {
	return subPkg == spiSubpkgName || strings.HasPrefix(subPkg, spiSubpkgName+"/")
}

func isAnyDomainSPIImport(pkgPath string, rules Rules) bool {
	_, subPkg, isDomainPkg := domainTargetFromImportPath(pkgPath, rules)
	return isDomainPkg && isSPISubpkg(subPkg)
}

func checkDomainLayers(pf parsedGoFile, rules Rules) []Violation {
	owner, rel, ok := domainRelPathFromFile(pf.relPath, rules.Module)
	if !ok {
		return nil
	}
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		pkg, err := strconv.Unquote(imp.Path.Value)
		if err != nil || permittedLayerImport(rel, pkg, owner, rules) {
			continue
		}
		out = append(out, Violation{
			Rule:    "rule4_domain_layer_import",
			File:    pf.relPath,
			Line:    pf.fset.Position(imp.Pos()).Line,
			Message: fmt.Sprintf("domain layer may not import %q", pkg),
		})
	}
	return out
}

func permittedLayerImport(rel, pkg, owner string, rules Rules) bool {
	switch {
	case strings.HasPrefix(rel, "public/"):
		return permittedPublicImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "spi/"):
		return permittedSPIImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/"):
		return permittedInternalLayerImport(rel, pkg, owner, rules)
	}
	return true
}

func permittedInternalLayerImport(rel, pkg, owner string, rules Rules) bool {
	switch {
	case strings.HasPrefix(rel, "internal/domain/"):
		return permittedDomainImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/ports/"):
		return permittedPortsImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/metrics/"):
		return permittedMetricsImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/service/"):
		return permittedServiceImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/jobs/"), strings.HasPrefix(rel, "internal/consumer/"):
		return permittedAsyncAdapterImport(pkg, owner, rules)
	case strings.HasPrefix(rel, "internal/transport/"):
		return permittedTransportImport(pkg, owner)
	case strings.HasPrefix(rel, "internal/store/"):
		return !packageWithin(pkg, owner+"/internal/transport")
	case strings.HasPrefix(rel, "internal/integration/"):
		return !packageWithin(pkg, rawImportPath) && !isBootstrapImport(pkg, rules)
	default:
		return permittedTransportImport(pkg, owner) && !packageWithin(pkg, owner+"/internal/transport")
	}
}

func permittedTransportImport(pkg, owner string) bool {
	return !packageWithin(pkg, owner+"/internal/store") &&
		!packageWithin(pkg, pgxImportPath) &&
		!packageWithin(pkg, rawImportPath)
}

func permittedAsyncAdapterImport(pkg, owner string, rules Rules) bool {
	for _, forbidden := range []string{
		owner + "/internal/store",
		owner + "/internal/transport",
		pgxImportPath,
		connectImportPath,
		rawImportPath,
	} {
		if packageWithin(pkg, forbidden) {
			return false
		}
	}
	return !isGeneratedProtoImport(pkg, rules)
}

func permittedPublicImport(pkg, owner string, rules Rules) bool {
	if packageWithin(pkg, owner+"/internal") || pkg == owner || isAnyDomainSPIImport(pkg, rules) || !isPureDomainImport(pkg, rules) {
		return false
	}
	return !packageWithin(pkg, dbImportPath)
}

// permittedSPIImport allows kernel/db (for same-transaction db.ScopedReader / db.Reader / db.Tx SPI hooks)
// while forbidding internal domain packages, root cycles, and transport/driver leaks.
func permittedSPIImport(pkg, owner string, rules Rules) bool {
	return !packageWithin(pkg, owner+"/internal") && pkg != owner && isPureDomainImport(pkg, rules)
}

func permittedDomainImport(pkg, owner string, rules Rules) bool {
	if !isPureDomainImport(pkg, rules) {
		return false
	}
	for _, forbidden := range []string{
		"database/sql",
		"net/http",
		dbImportPath,
		owner + "/internal/service",
		owner + "/internal/store",
		owner + "/internal/transport",
		owner + "/internal/jobs",
	} {
		if packageWithin(pkg, forbidden) {
			return false
		}
	}
	return true
}

func permittedPortsImport(pkg, owner string, rules Rules) bool {
	if !isPureDomainImport(pkg, rules) {
		return false
	}
	for _, forbidden := range []string{
		owner + "/internal/store",
		owner + "/internal/transport",
		owner + "/internal/service",
		owner + "/internal/jobs",
		owner + "/internal/metrics",
		otelMetricImportPath,
		httpkitImportPath,
	} {
		if packageWithin(pkg, forbidden) {
			return false
		}
	}
	return true
}

func permittedMetricsImport(pkg, owner string, rules Rules) bool {
	for _, forbidden := range []string{
		owner + "/internal/store",
		owner + "/internal/transport",
		owner + "/internal/service",
		owner + "/internal/jobs",
		connectImportPath,
		"google.golang.org/protobuf",
		pgxImportPath,
		rawImportPath,
		httpkitImportPath,
	} {
		if packageWithin(pkg, forbidden) {
			return false
		}
	}
	return !isGeneratedProtoImport(pkg, rules)
}

func permittedServiceImport(pkg, owner string, rules Rules) bool {
	if !isPureDomainImport(pkg, rules) {
		return false
	}
	for _, forbidden := range []string{
		owner + "/internal/store",
		owner + "/internal/transport",
		httpkitImportPath,
		otelMetricImportPath,
		owner + "/internal/psp/stripe",
		owner + "/internal/psp/airwallex",
		owner + "/internal/tax/stripetax",
		owner + "/internal/telegram",
		owner + "/internal/resend",
		owner + "/internal/provider",
		owner + "/internal/oauthprov",
		webauthnImportPath,
	} {
		if packageWithin(pkg, forbidden) {
			return false
		}
	}
	return true
}

func isPureDomainImport(pkg string, rules Rules) bool {
	for _, prefix := range []string{
		pgxImportPath,
		riverImportPath,
		connectImportPath,
		"google.golang.org/protobuf",
		rawImportPath,
	} {
		if packageWithin(pkg, prefix) {
			return false
		}
	}
	return !isGeneratedProtoImport(pkg, rules)
}

func isGeneratedProtoImport(pkg string, rules Rules) bool {
	for _, mod := range rules.domainModulePrefixes() {
		if packageWithin(pkg, mod+"/api/gen") {
			return true
		}
	}
	return false
}

func isBootstrapImport(pkg string, rules Rules) bool {
	for _, mod := range rules.domainModulePrefixes() {
		if packageWithin(pkg, mod+"/bootstrap") {
			return true
		}
	}
	return false
}

func packageWithin(pkg, prefix string) bool {
	return pkg == prefix || strings.HasPrefix(pkg, prefix+"/")
}

// --- Rule A / B / G: Uniform Orthogonal Domain Layout Guardrails ---

func checkRuleAServiceRootNoFiles(pf parsedGoFile, rules Rules) []Violation {
	_, rel, ok := domainRelPathFromFile(pf.relPath, rules.Module)
	if !ok || strings.HasSuffix(pf.relPath, "_test.go") {
		return nil
	}
	rest, found := strings.CutPrefix(rel, "internal/service/")
	if !found || rest == "" || strings.Contains(rest, "/") {
		return nil
	}
	return []Violation{{
		Rule:    ruleServiceRootNoFiles,
		File:    pf.relPath,
		Line:    1,
		Message: "non-test Go files must not live directly in internal/service/ root; place services in subpackages under internal/service/<feature>/",
	}}
}

func checkRuleBServiceNoConfigFile(pf parsedGoFile, rules Rules) []Violation {
	_, rel, ok := domainRelPathFromFile(pf.relPath, rules.Module)
	if !ok || !strings.HasPrefix(rel, "internal/service/") || path.Base(rel) != "config.go" {
		return nil
	}
	return []Violation{{
		Rule:    ruleServiceNoConfig,
		File:    pf.relPath,
		Line:    1,
		Message: "internal/service/ packages must not define config.go; keep configuration in domain root config.go",
	}}
}

func checkRuleIntegrationTestOnly(pf parsedGoFile, rules Rules) []Violation {
	_, rel, ok := domainRelPathFromFile(pf.relPath, rules.Module)
	if !ok || !strings.HasPrefix(rel, "internal/integration/") || strings.HasSuffix(pf.relPath, "_test.go") {
		return nil
	}
	return []Violation{{
		Rule:    ruleIntegrationTestOnly,
		File:    pf.relPath,
		Line:    1,
		Message: "domains/<domain>/internal/integration/ may contain only *_test.go files",
	}}
}

func checkRuleGDomainRootNoInternalExports(pf parsedGoFile, rules Rules) []Violation {
	if !isDomainModuleGoFile(pf.relPath, rules.Module) {
		return nil
	}
	internalAliases, dotViolations := collectInternalImportAliases(pf)
	out := dotViolations
	if len(internalAliases) == 0 {
		return out
	}

	for _, decl := range pf.astFile.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			out = append(out, checkGenDeclInternalExports(pf, d, internalAliases)...)
		case *ast.FuncDecl:
			out = append(out, checkFuncDeclInternalExports(pf, d, internalAliases)...)
		}
	}
	return out
}

func collectInternalImportAliases(pf parsedGoFile) (map[string]string, []Violation) {
	aliases := make(map[string]string)
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !isInternalImportPath(pkgPath) {
			continue
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				out = append(out, Violation{
					Rule:    ruleDomainRootNoInternalExports,
					File:    pf.relPath,
					Line:    pf.fset.Position(imp.Pos()).Line,
					Message: fmt.Sprintf("domain root must not dot-import internal package %q", pkgPath),
				})
				continue
			default:
				aliases[imp.Name.Name] = pkgPath
				continue
			}
		}
		aliases[path.Base(pkgPath)] = pkgPath
	}
	return aliases, out
}

func checkGenDeclInternalExports(pf parsedGoFile, decl *ast.GenDecl, internalAliases map[string]string) []Violation {
	var out []Violation
	for _, spec := range decl.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if !s.Name.IsExported() {
				continue
			}
			out = append(out, checkTypeSpecInternalExports(pf, s, internalAliases)...)
		case *ast.ValueSpec:
			out = append(out, checkValueSpecInternalExports(pf, s, internalAliases)...)
		}
	}
	return out
}

func checkTypeSpecInternalExports(pf parsedGoFile, ts *ast.TypeSpec, internalAliases map[string]string) []Violation {
	var out []Violation
	if ts.TypeParams != nil {
		out = append(out, findInternalSelectorRefs(pf, ts.TypeParams, internalAliases, "type "+ts.Name.Name)...)
	}
	switch def := ts.Type.(type) {
	case *ast.StructType:
		out = append(out, checkExportedFieldListInternalRefs(pf, def.Fields, internalAliases, "field "+ts.Name.Name)...)
	case *ast.InterfaceType:
		out = append(out, checkExportedFieldListInternalRefs(pf, def.Methods, internalAliases, "interface "+ts.Name.Name)...)
	default:
		out = append(out, findInternalSelectorRefs(pf, ts.Type, internalAliases, "type "+ts.Name.Name)...)
	}
	return out
}

func checkExportedFieldListInternalRefs(pf parsedGoFile, fl *ast.FieldList, internalAliases map[string]string, prefix string) []Violation {
	if fl == nil {
		return nil
	}
	var out []Violation
	for _, field := range fl.List {
		if len(field.Names) == 0 {
			out = append(out, findInternalSelectorRefs(pf, field.Type, internalAliases, prefix)...)
			continue
		}
		for _, name := range field.Names {
			if name.IsExported() {
				out = append(out, findInternalSelectorRefs(pf, field.Type, internalAliases, prefix+"."+name.Name)...)
			}
		}
	}
	return out
}

func checkValueSpecInternalExports(pf parsedGoFile, vs *ast.ValueSpec, internalAliases map[string]string) []Violation {
	var out []Violation
	anyExported := false
	for i, name := range vs.Names {
		if !name.IsExported() {
			continue
		}
		anyExported = true
		if i < len(vs.Values) {
			out = append(out, findInternalSelectorRefs(pf, vs.Values[i], internalAliases, "value "+name.Name)...)
		}
	}
	if anyExported && vs.Type != nil {
		out = append(out, findInternalSelectorRefs(pf, vs.Type, internalAliases, "value "+vs.Names[0].Name)...)
	}
	return out
}

func checkFuncDeclInternalExports(pf parsedGoFile, fn *ast.FuncDecl, internalAliases map[string]string) []Violation {
	if fn.Name == nil || !fn.Name.IsExported() || fn.Type == nil {
		return nil
	}
	label := "func " + fn.Name.Name
	if fn.Recv != nil {
		recvName := receiverStructName(fn.Recv)
		if recvName == "" || !ast.IsExported(recvName) {
			return nil
		}
		label = "method " + recvName + "." + fn.Name.Name
	}
	return findInternalSelectorRefs(pf, fn.Type, internalAliases, label)
}

func findInternalSelectorRefs(pf parsedGoFile, node ast.Node, internalAliases map[string]string, label string) []Violation {
	if node == nil {
		return nil
	}
	var out []Violation
	ast.Inspect(node, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkgPath, isInternal := internalAliases[id.Name]
		if !isInternal {
			return true
		}
		out = append(out, Violation{
			Rule:    ruleDomainRootNoInternalExports,
			File:    pf.relPath,
			Line:    pf.fset.Position(sel.Pos()).Line,
			Message: fmt.Sprintf("exported %s in domain root must not reference internal package %q (%s.%s)", label, pkgPath, id.Name, sel.Sel.Name),
		})
		return true
	})
	return out
}

// --- Rule 5: No cross-domain DB transactions in public/ or exported Module methods ---

func resolveImportAliases(f *ast.File, targetImportPath, defaultAlias string) map[string]bool {
	aliases := map[string]bool{}
	imported := false
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != targetImportPath {
			continue
		}
		imported = true
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			aliases[imp.Name.Name] = true
		} else {
			aliases[defaultAlias] = true
		}
	}
	if !imported {
		// Fallback for minimal AST snippets that omit explicit import declarations.
		aliases[defaultAlias] = true
	}
	return aliases
}

func checkRule5NoCrossDomainDBTx(pf parsedGoFile, rules Rules) []Violation {
	_, rel, isDomain := domainRelPathFromFile(pf.relPath, rules.Module)
	isPublic := isDomain && strings.HasPrefix(rel, "public/") && strings.HasSuffix(rel, ".go")
	isModuleFile := isDomainModuleGoFile(pf.relPath, rules.Module)
	if !isPublic && !isModuleFile {
		return nil
	}

	dbAliases := resolveImportAliases(pf.astFile, dbImportPath, "db")
	var out []Violation
	if isPublic {
		out = append(out, checkPublicCrossDomainDBTx(pf, dbAliases)...)
	}
	if isModuleFile {
		out = append(out, checkModuleCrossDomainDBTx(pf, dbAliases)...)
	}
	return out
}

func checkPublicCrossDomainDBTx(pf parsedGoFile, dbAliases map[string]bool) []Violation {
	var out []Violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !packageWithin(pkgPath, dbImportPath) {
			continue
		}
		out = append(out, Violation{
			Rule:    ruleCrossDomainDBTx,
			File:    pf.relPath,
			Line:    pf.fset.Position(imp.Pos()).Line,
			Message: fmt.Sprintf("public contract %q must not import %q", pf.relPath, pkgPath),
		})
	}
	ast.Inspect(pf.astFile, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && dbAliases[id.Name] && forbiddenCrossDomainDBTypes[sel.Sel.Name] {
			out = append(out, Violation{
				Rule:    ruleCrossDomainDBTx,
				File:    pf.relPath,
				Line:    pf.fset.Position(sel.Pos()).Line,
				Message: fmt.Sprintf("public contract %q must not reference %s.%s", pf.relPath, id.Name, sel.Sel.Name),
			})
		}
		return true
	})
	return out
}

func checkModuleCrossDomainDBTx(pf parsedGoFile, dbAliases map[string]bool) []Violation {
	var out []Violation
	for _, decl := range pf.astFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Name == nil || !fn.Name.IsExported() || receiverStructName(fn.Recv) != "Module" {
			continue
		}
		for _, fl := range []*ast.FieldList{fn.Type.Params, fn.Type.Results} {
			if fl == nil {
				continue
			}
			ast.Inspect(fl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && dbAliases[id.Name] && forbiddenCrossDomainDBTypes[sel.Sel.Name] {
					out = append(out, Violation{
						Rule:    ruleCrossDomainDBTx,
						File:    pf.relPath,
						Line:    pf.fset.Position(sel.Pos()).Line,
						Message: fmt.Sprintf("exported Module method %s must not accept/return %s.%s", fn.Name.Name, id.Name, sel.Sel.Name),
					})
				}
				return true
			})
		}
	}
	return out
}

func isDomainModuleGoFile(relPath, module string) bool {
	_, rel, ok := domainRelPathFromFile(relPath, module)
	if !ok || strings.Contains(rel, "/") {
		return false
	}
	return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
}

func receiverStructName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	t := recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
