package policy_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const (
	modulePath     = "github.com/felinics/memoh/v2"
	rawImportPath  = modulePath + "/kernel/db/raw"
	apperrImport   = modulePath + "/kernel/apperr"
	eeImportPrefix = modulePath + "/ee"
)

var forbiddenKernelNouns = []string{
	"bot",
	"conversation",
	"channel",
	"billing",
	"invoice",
	"wallet",
	"waitlist",
	"sandbox",
	"kibotos",
	"memoh",
}

var benignBotWords = []string{
	"both",
	"bottom",
	"bottoms",
	"bottle",
	"bottles",
}

var txTypeNames = []string{
	"Tx",
	"ReadTx",
	"GlobalTx",
	"GlobalHandle",
	"Reader",
	"GlobalReader",
	"GlobalExec",
	"DBTX",
	"Pool",
	"pgx.Tx",
	"pgxpool.Pool",
	"sql.Tx",
	"sql.DB",
}

type violation struct {
	Rule    string
	File    string
	Line    int
	Message string
}

func (v violation) String() string {
	if v.Line > 0 {
		return fmt.Sprintf("[%s] %s:%d: %s", v.Rule, v.File, v.Line, v.Message)
	}
	return fmt.Sprintf("[%s] %s: %s", v.Rule, v.File, v.Message)
}

type parsedGoFile struct {
	relPath string
	relDir  string
	fset    *token.FileSet
	astFile *ast.File
}

func TestRepositoryArchitectureBoundaries(t *testing.T) {
	t.Parallel()

	files, allKernelPaths, err := loadLiveRepo("..")
	if err != nil {
		t.Fatalf("load repository sources: %v", err)
	}

	violations, err := evaluateBoundaries(files, allKernelPaths)
	if err != nil {
		t.Fatalf("evaluate architecture boundaries: %v", err)
	}
	if len(violations) > 0 {
		var sb strings.Builder
		for _, v := range violations {
			sb.WriteString("\n  - ")
			sb.WriteString(v.String())
		}
		t.Fatalf("found %d architecture boundary violation(s):%s", len(violations), sb.String())
	}
}

func TestBoundaryRulesInMemory(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		files          map[string]string
		extraPaths     []string
		wantRuleSubstr string
	}{
		{
			name: "rule1_valid_kernel_allows_module_import_and_header_string_literal",
			files: map[string]string{
				"kernel/rpckit/rpckit.go": `package rpckit

import "github.com/felinics/memoh/v2/kernel/apperr"

const internalTokenHeader = "X-Memoh-Internal-Token"

func check(both bool) error {
	if both {
		return apperr.New(apperr.KindUnauthenticated, "rpc.unauth", "invalid token")
	}
	return nil
}
`,
			},
		},
		{
			name: "rule1_rejects_domain_noun_in_kernel_identifier",
			files: map[string]string{
				"kernel/httpkit/bad.go": `package httpkit

func resolveBotID() string { return "ok" }
`,
			},
			wantRuleSubstr: "rule1_kernel_no_business_nouns",
		},
		{
			name: "rule1_rejects_domain_noun_in_kernel_package_or_type",
			files: map[string]string{
				"kernel/cache/cache.go": `package cache

type WalletSnapshot struct {
	Balance int64
}
`,
			},
			wantRuleSubstr: "rule1_kernel_no_business_nouns",
		},
		{
			name:           "rule1_rejects_domain_noun_in_kernel_file_path",
			files:          map[string]string{},
			extraPaths:     []string{"kernel/sandbox/runner.txt"},
			wantRuleSubstr: "rule1_kernel_no_business_nouns",
		},
		{
			name: "rule2_allows_non_tx_values_in_context_with_value",
			files: map[string]string{
				"domains/iam/internal/transport/ctx.go": `package transport

import "context"

type reqIDKey struct{}

func attach(ctx context.Context, reqID string) context.Context {
	return context.WithValue(ctx, reqIDKey{}, reqID)
}
`,
			},
		},
		{
			name: "rule2_rejects_opaque_tx_param_in_context_with_value",
			files: map[string]string{
				"domains/iam/internal/service/svc.go": `package service

import (
	"context"

	"github.com/felinics/memoh/v2/kernel/db"
)

type txKey struct{}

func smuggle(ctx context.Context, r db.ReadTx) context.Context {
	return context.WithValue(ctx, txKey{}, r)
}
`,
			},
			wantRuleSubstr: "rule2_no_ctx_tx",
		},
		{
			name: "rule2_rejects_pgx_tx_and_pool_in_internal_context_with_value",
			files: map[string]string{
				"internal/bootstrap/bad.go": `package bootstrap

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

type poolKey struct{}

type Holder struct {
	dbPool *pgxpool.Pool
}

func (h *Holder) Bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, poolKey{}, h.dbPool)
}
`,
			},
			wantRuleSubstr: "rule2_no_ctx_tx",
		},
		{
			name: "rule3_allows_static_and_non_error_formatted_safe_messages",
			files: map[string]string{
				"domains/billing/internal/service/svc.go": `package service

import (
	"fmt"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

func checkLimit(cause error, limit int) error {
	if cause != nil {
		return apperr.Wrap(cause, apperr.KindInternal, "bill.db_failed", "unable to load subscription")
	}
	return apperr.New(apperr.KindInvalidInput, "bill.limit", fmt.Sprintf("exceeded max seats (%d)", limit))
}
`,
			},
		},
		{
			name: "rule3_rejects_err_error_concatenation_in_apperr_new",
			files: map[string]string{
				"domains/iam/internal/service/bad.go": `package service

import "github.com/felinics/memoh/v2/kernel/apperr"

func fail(err error) error {
	return apperr.New(apperr.KindInternal, "iam.fail", "failed: "+err.Error())
}
`,
			},
			wantRuleSubstr: "rule3_no_error_leak_in_apperr",
		},
		{
			name: "rule3_rejects_fmt_sprintf_with_err_in_apperr_wrap",
			files: map[string]string{
				"kernel/httpkit/bad_err.go": `package httpkit

import (
	"fmt"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

func wrapBad(dbErr error) error {
	return apperr.Wrap(dbErr, apperr.KindDependency, "http.upstream", fmt.Sprintf("upstream error: %v", dbErr))
}
`,
			},
			wantRuleSubstr: "rule3_no_error_leak_in_apperr",
		},
		{
			name: "rule3_rejects_indirect_local_var_containing_err_error",
			files: map[string]string{
				"domains/llm/internal/service/bad.go": `package service

import "github.com/felinics/memoh/v2/kernel/apperr"

func wrapIndirect(err error) error {
	msg := err.Error()
	return apperr.Wrap(err, apperr.KindInternal, "llm.err", msg)
}
`,
			},
			wantRuleSubstr: "rule3_no_error_leak_in_apperr",
		},
		{
			name: "rule4_allows_store_and_approved_kernel_packages_to_import_db_raw",
			files: map[string]string{
				"domains/iam/internal/store/store.go": `package store

import _ "github.com/felinics/memoh/v2/kernel/db/raw"
`,
				"kernel/jobs/jobs.go": `package jobs

import _ "github.com/felinics/memoh/v2/kernel/db/raw"
`,
			},
		},
		{
			name: "rule4_rejects_domain_service_importing_db_raw",
			files: map[string]string{
				"domains/iam/internal/service/leak.go": `package service

import _ "github.com/felinics/memoh/v2/kernel/db/raw"
`,
			},
			wantRuleSubstr: "rule4_db_raw_allowlist",
		},
		{
			name: "rule4_rejects_cmd_or_unapproved_kernel_importing_db_raw",
			files: map[string]string{
				"cmd/api/main.go": `package main

import _ "github.com/felinics/memoh/v2/kernel/db/raw"

func main() {}
`,
			},
			wantRuleSubstr: "rule4_db_raw_allowlist",
		},
		{
			name: "rule4_allows_ee_domain_store_to_import_db_raw",
			files: map[string]string{
				"ee/domains/billing/internal/store/store.go": `package store

import _ "github.com/felinics/memoh/v2/kernel/db/raw"
`,
			},
		},
		{
			name: "rule5_allows_ee_packages_to_import_ee_packages",
			files: map[string]string{
				"ee/bootstrap/bootstrap.go": `package bootstrap

import _ "github.com/felinics/memoh/v2/ee/domains/billing"
`,
			},
		},
		{
			name: "rule5_rejects_oss_package_importing_ee_package",
			files: map[string]string{
				"internal/bootstrap/leak.go": `package bootstrap

import _ "github.com/felinics/memoh/v2/ee/domains/billing"
`,
			},
			wantRuleSubstr: "rule5_oss_no_ee_imports",
		},
		{
			name: "rule2_rejects_tx_in_ee_domain_and_ee_bootstrap_context",
			files: map[string]string{
				"ee/domains/billing/internal/service/bad.go": `package service

import (
	"context"

	"github.com/felinics/memoh/v2/kernel/db"
)

type txKey struct{}

func smuggle(ctx context.Context, tx db.Tx) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}
`,
			},
			wantRuleSubstr: "rule2_no_ctx_tx",
		},
		{
			name: "rule3_rejects_apperr_leak_in_ee_bootstrap",
			files: map[string]string{
				"ee/bootstrap/bad.go": `package bootstrap

import "github.com/felinics/memoh/v2/kernel/apperr"

func fail(err error) error {
	return apperr.Wrap(err, apperr.KindInternal, "ee.fail", err.Error())
}
`,
			},
			wantRuleSubstr: "rule3_no_error_leak_in_apperr",
		},
		{
			name: "rule4_allows_cross_domain_public_imports",
			files: map[string]string{
				"ee/domains/billing/internal/service/svc.go": `package service

import _ "github.com/felinics/memoh/v2/domains/iam/public"
`,
			},
		},
		{
			name: "rule4_rejects_cross_domain_non_public_import",
			files: map[string]string{
				"ee/domains/billing/internal/service/leak.go": `package service

import _ "github.com/felinics/memoh/v2/domains/iam"
`,
			},
			wantRuleSubstr: "rule4_cross_domain_import",
		},
		{
			name: "rule5_rejects_oss_domain_importing_ee_root",
			files: map[string]string{
				"domains/iam/leak.go": `package iam

import _ "github.com/felinics/memoh/v2/ee"
`,
			},
			wantRuleSubstr: "rule5_oss_no_ee_imports",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			allPaths := slices.Clone(tc.extraPaths)
			for p := range tc.files {
				if p == "kernel" || strings.HasPrefix(p, "kernel/") {
					allPaths = append(allPaths, p)
				}
			}

			got, err := evaluateBoundaries(tc.files, allPaths)
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}

			if tc.wantRuleSubstr == "" {
				if len(got) > 0 {
					t.Fatalf("expected 0 violations, got %v", got)
				}
				return
			}

			matched := false
			for _, v := range got {
				if strings.Contains(v.Rule, tc.wantRuleSubstr) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected violation matching %q, got %v", tc.wantRuleSubstr, got)
			}
		})
	}
}

func loadLiveRepo(rootDir string) (map[string]string, []string, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()

	goFiles := make(map[string]string)
	var kernelPaths []string

	err = fs.WalkDir(root.FS(), ".", func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		relPath = filepath.ToSlash(relPath)
		if relPath == "." {
			return nil
		}

		base := filepath.Base(relPath)
		if d.IsDir() {
			if strings.HasPrefix(base, ".") || base == "vendor" || base == "node_modules" {
				return fs.SkipDir
			}
		}

		if relPath == "kernel" || strings.HasPrefix(relPath, "kernel/") {
			kernelPaths = append(kernelPaths, relPath)
		}

		if d.IsDir() || !strings.HasSuffix(relPath, ".go") {
			return nil
		}

		data, readErr := root.ReadFile(relPath)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				return nil
			}
			return readErr
		}
		goFiles[relPath] = string(data)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return goFiles, kernelPaths, nil
}

func evaluateBoundaries(goFiles map[string]string, kernelPaths []string) ([]violation, error) {
	var violations []violation

	// Rule 1 (file/dir names under kernel/**).
	sortedKernelPaths := slices.Clone(kernelPaths)
	slices.Sort(sortedKernelPaths)
	for _, p := range sortedKernelPaths {
		if noun, bad := findForbiddenKernelNoun(p); bad {
			violations = append(violations, violation{
				Rule:    "rule1_kernel_no_business_nouns",
				File:    p,
				Message: fmt.Sprintf("kernel path %q contains domain-specific noun %q", p, noun),
			})
		}
	}

	relPaths := make([]string, 0, len(goFiles))
	for p := range goFiles {
		relPaths = append(relPaths, filepath.ToSlash(p))
	}
	slices.Sort(relPaths)

	parsed := make([]parsedGoFile, 0, len(relPaths))
	pkgStructFields := make(map[string]map[string]string) // relDir -> fieldName -> typeStr
	pkgVarTypes := make(map[string]map[string]string)     // relDir -> varName -> typeStr

	for _, relPath := range relPaths {
		fset := token.NewFileSet()
		astFile, err := parser.ParseFile(fset, relPath, goFiles[relPath], parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", relPath, err)
		}
		relDir := filepath.ToSlash(filepath.Dir(relPath))
		if relDir == "." {
			relDir = ""
		}
		pf := parsedGoFile{
			relPath: relPath,
			relDir:  relDir,
			fset:    fset,
			astFile: astFile,
		}
		parsed = append(parsed, pf)
		collectPackageDeclarations(astFile, relDir, pkgStructFields, pkgVarTypes)
	}

	for _, pf := range parsed {
		if isUnderDir(pf.relPath, "kernel") {
			violations = append(violations, checkRule1KernelAST(pf)...)
		}
		if isUnderDir(pf.relPath, "domains") || isUnderDir(pf.relPath, "internal") || isUnderDir(pf.relPath, "ee/domains") || isUnderDir(pf.relPath, "ee/bootstrap") {
			violations = append(violations, checkRule2NoTxInContext(pf, pkgStructFields[pf.relDir], pkgVarTypes[pf.relDir])...)
		}
		if isUnderDir(pf.relPath, "domains") || isUnderDir(pf.relPath, "kernel") || isUnderDir(pf.relPath, "internal") || isUnderDir(pf.relPath, "ee/domains") || isUnderDir(pf.relPath, "ee/bootstrap") {
			violations = append(violations, checkRule3NoAppErrMessageLeak(pf)...)
		}
		violations = append(violations, checkRule4RawImportAllowlist(pf)...)
		violations = append(violations, checkRule4CrossDomainImports(pf)...)
		violations = append(violations, checkRule5NoOSSImportsEE(pf)...)
	}

	return violations, nil
}

func isUnderDir(relPath, topDir string) bool {
	return relPath == topDir || strings.HasPrefix(relPath, topDir+"/")
}

// --- Rule 1: kernel/ zero business nouns ---

func checkRule1KernelAST(pf parsedGoFile) []violation {
	var out []violation

	// Prevent ImportSpec.Name from being visited twice while still checking explicit import aliases.
	for _, imp := range pf.astFile.Imports {
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			if noun, bad := findForbiddenKernelNoun(imp.Name.Name); bad {
				pos := pf.fset.Position(imp.Name.Pos())
				out = append(out, violation{
					Rule:    "rule1_kernel_no_business_nouns",
					File:    pf.relPath,
					Line:    pos.Line,
					Message: fmt.Sprintf("import alias %q in kernel contains domain-specific noun %q", imp.Name.Name, noun),
				})
			}
		}
	}

	ast.Inspect(pf.astFile, func(n ast.Node) bool {
		if _, isImp := n.(*ast.ImportSpec); isImp {
			return false
		}
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if noun, bad := findForbiddenKernelNoun(id.Name); bad {
			pos := pf.fset.Position(id.Pos())
			out = append(out, violation{
				Rule:    "rule1_kernel_no_business_nouns",
				File:    pf.relPath,
				Line:    pos.Line,
				Message: fmt.Sprintf("identifier %q in kernel contains domain-specific noun %q", id.Name, noun),
			})
		}
		return true
	})

	return out
}

func findForbiddenKernelNoun(s string) (string, bool) {
	lower := strings.ToLower(s)
	tokens := splitIdentifierTokens(s)

	for _, noun := range forbiddenKernelNouns {
		if noun == "bot" {
			for _, tok := range tokens {
				if tok == "bot" || tok == "bots" {
					return "bot", true
				}
				if strings.Contains(tok, "bot") && !slices.Contains(benignBotWords, tok) {
					return "bot", true
				}
			}
			continue
		}
		if strings.Contains(lower, noun) {
			return noun, true
		}
	}
	return "", false
}

func splitIdentifierTokens(s string) []string {
	var tokens []string
	var cur []rune

	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}

	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

// --- Rule 2: No transaction/pool handles smuggled in context.WithValue ---

func collectPackageDeclarations(
	f *ast.File,
	relDir string,
	structFields map[string]map[string]string,
	varTypes map[string]map[string]string,
) {
	if structFields[relDir] == nil {
		structFields[relDir] = make(map[string]string)
	}
	if varTypes[relDir] == nil {
		varTypes[relDir] = make(map[string]string)
	}

	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				st, ok := s.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				for _, field := range st.Fields.List {
					tStr := exprTypeString(field.Type)
					for _, name := range field.Names {
						structFields[relDir][name.Name] = tStr
					}
				}
			case *ast.ValueSpec:
				tStr := exprTypeString(s.Type)
				if tStr == "" {
					continue
				}
				for _, name := range s.Names {
					varTypes[relDir][name.Name] = tStr
				}
			}
		}
	}
}

func checkRule2NoTxInContext(pf parsedGoFile, fieldTypes, pkgVars map[string]string) []violation {
	ctxAliases := resolveImportAliases(pf.astFile, "context", "context")
	var out []violation

	inspectFunc := func(recv *ast.FieldList, ft *ast.FuncType, body *ast.BlockStmt) {
		if body == nil {
			return
		}
		localTypes := maps.Clone(pkgVars)
		if localTypes == nil {
			localTypes = make(map[string]string)
		}
		recordFieldListTypes(recv, localTypes)
		if ft != nil {
			recordFieldListTypes(ft.Params, localTypes)
			recordFieldListTypes(ft.Results, localTypes)
		}

		ast.Inspect(body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.FuncLit:
				recordFieldListTypes(stmt.Type.Params, localTypes)
				recordFieldListTypes(stmt.Type.Results, localTypes)
			case *ast.ValueSpec:
				tStr := exprTypeString(stmt.Type)
				for i, name := range stmt.Names {
					if tStr != "" {
						localTypes[name.Name] = tStr
					} else if i < len(stmt.Values) {
						if inferred := inferExprTxType(stmt.Values[i], localTypes, fieldTypes); inferred != "" {
							localTypes[name.Name] = inferred
						}
					}
				}
			case *ast.AssignStmt:
				if len(stmt.Lhs) == 1 && len(stmt.Rhs) == 1 {
					if id, ok := stmt.Lhs[0].(*ast.Ident); ok {
						if inferred := inferExprTxType(stmt.Rhs[0], localTypes, fieldTypes); inferred != "" {
							localTypes[id.Name] = inferred
						}
					}
				} else if len(stmt.Lhs) == 2 && len(stmt.Rhs) == 1 {
					// e.g. tx, err := pool.Begin(ctx)
					if id, ok := stmt.Lhs[0].(*ast.Ident); ok {
						if inferred := inferExprTxType(stmt.Rhs[0], localTypes, fieldTypes); inferred != "" {
							localTypes[id.Name] = inferred
						}
					}
				}
			case *ast.CallExpr:
				sel, ok := stmt.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "WithValue" || len(stmt.Args) != 3 {
					return true
				}
				pkgIdent, ok := sel.X.(*ast.Ident)
				if !ok || !ctxAliases[pkgIdent.Name] {
					return true
				}
				valExpr := stmt.Args[2]
				if reason, bad := isTxOrPoolValueExpr(valExpr, localTypes, fieldTypes); bad {
					pos := pf.fset.Position(stmt.Pos())
					out = append(out, violation{
						Rule:    "rule2_no_ctx_tx",
						File:    pf.relPath,
						Line:    pos.Line,
						Message: fmt.Sprintf("context.WithValue must not store transaction or pool handle (%s)", reason),
					})
				}
			}
			return true
		})
	}

	for _, decl := range pf.astFile.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			inspectFunc(fn.Recv, fn.Type, fn.Body)
		}
	}
	return out
}

func recordFieldListTypes(fl *ast.FieldList, dst map[string]string) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		tStr := exprTypeString(field.Type)
		for _, name := range field.Names {
			dst[name.Name] = tStr
		}
	}
}

func isTxOrPoolValueExpr(expr ast.Expr, localTypes, fieldTypes map[string]string) (string, bool) {
	if inferred := inferExprTxType(expr, localTypes, fieldTypes); inferred != "" && isForbiddenTxType(inferred) {
		return inferred, true
	}
	switch e := unwrapParensAndAddr(expr).(type) {
	case *ast.Ident:
		if isTxOrPoolIdentName(e.Name) {
			return e.Name, true
		}
	case *ast.SelectorExpr:
		if isTxOrPoolIdentName(e.Sel.Name) {
			return e.Sel.Name, true
		}
	}
	return "", false
}

func inferExprTxType(expr ast.Expr, localTypes, fieldTypes map[string]string) string {
	switch e := unwrapParensAndAddr(expr).(type) {
	case *ast.Ident:
		return localTypes[e.Name]
	case *ast.SelectorExpr:
		return fieldTypes[e.Sel.Name]
	case *ast.CompositeLit:
		return exprTypeString(e.Type)
	case *ast.TypeAssertExpr:
		return exprTypeString(e.Type)
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Begin", "BeginTx", "UnwrapTx", "UnwrapReadTx", "UnwrapGlobalTx":
				return "pgx.Tx"
			case "RawPool":
				return "pgxpool.Pool"
			}
		}
	}
	return ""
}

func unwrapParensAndAddr(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.UnaryExpr:
			if e.Op == token.AND || e.Op == token.MUL {
				expr = e.X
				continue
			}
			return expr
		default:
			return expr
		}
	}
}

func exprTypeString(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return exprTypeString(e.X)
	case *ast.SelectorExpr:
		if x := exprTypeString(e.X); x != "" {
			return x + "." + e.Sel.Name
		}
		return e.Sel.Name
	case *ast.IndexExpr:
		return exprTypeString(e.X)
	case *ast.IndexListExpr:
		return exprTypeString(e.X)
	default:
		return ""
	}
}

func isForbiddenTxType(typeStr string) bool {
	if slices.Contains(txTypeNames, typeStr) {
		return true
	}
	base := typeStr
	if _, after, ok := strings.Cut(typeStr, "."); ok {
		base = after
	}
	return slices.Contains(txTypeNames, base)
}

func isTxOrPoolIdentName(name string) bool {
	tokens := splitIdentifierTokens(name)
	return slices.Contains(tokens, "tx") || slices.Contains(tokens, "pool")
}

// --- Rule 3: No err.Error() or fmt.Sprintf(... err ...) in apperr.New / apperr.Wrap safeMessage ---

func checkRule3NoAppErrMessageLeak(pf parsedGoFile) []violation {
	apperrAliases := resolveImportAliases(pf.astFile, apperrImport, "apperr")
	fmtAliases := resolveImportAliases(pf.astFile, "fmt", "fmt")
	inAppErrPkg := pf.relDir == "kernel/apperr"

	var out []violation

	for _, decl := range pf.astFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		errorVars := make(map[string]bool)
		collectErrorTypedParams(fn.Type, errorVars)
		localExprs := make(map[string]ast.Expr)

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.FuncLit:
				collectErrorTypedParams(stmt.Type, errorVars)
			case *ast.ValueSpec:
				isErrType := exprTypeString(stmt.Type) == "error"
				for i, name := range stmt.Names {
					if isErrType {
						errorVars[name.Name] = true
					}
					if i < len(stmt.Values) {
						localExprs[name.Name] = stmt.Values[i]
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range stmt.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					if i < len(stmt.Rhs) {
						localExprs[id.Name] = stmt.Rhs[i]
					}
					if isErrorIdentName(id.Name) {
						errorVars[id.Name] = true
					}
				}
			case *ast.CallExpr:
				msgExpr, causeIdent, ok := extractAppErrSafeMessageArg(stmt, apperrAliases, inAppErrPkg)
				if !ok {
					return true
				}
				if reason, leaked := exprLeaksErrorDetail(msgExpr, causeIdent, errorVars, localExprs, fmtAliases, 0); leaked {
					pos := pf.fset.Position(stmt.Pos())
					out = append(out, violation{
						Rule:    "rule3_no_error_leak_in_apperr",
						File:    pf.relPath,
						Line:    pos.Line,
						Message: fmt.Sprintf("apperr safeMessage must not include internal error text (%s)", reason),
					})
				}
			}
			return true
		})
	}

	return out
}

func collectErrorTypedParams(ft *ast.FuncType, dst map[string]bool) {
	if ft == nil {
		return
	}
	for _, list := range []*ast.FieldList{ft.Params, ft.Results} {
		if list == nil {
			continue
		}
		for _, f := range list.List {
			tStr := exprTypeString(f.Type)
			if tStr == "error" || strings.HasSuffix(tStr, ".Error") {
				for _, n := range f.Names {
					dst[n.Name] = true
				}
			}
		}
	}
}

func extractAppErrSafeMessageArg(call *ast.CallExpr, apperrAliases map[string]bool, inAppErrPkg bool) (msg ast.Expr, causeIdent string, ok bool) {
	var fnName string
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkgIdent, isIdent := fun.X.(*ast.Ident)
		if !isIdent || !apperrAliases[pkgIdent.Name] {
			return nil, "", false
		}
		fnName = fun.Sel.Name
	case *ast.Ident:
		if !inAppErrPkg {
			return nil, "", false
		}
		fnName = fun.Name
	default:
		return nil, "", false
	}

	switch fnName {
	case "New":
		if len(call.Args) == 3 {
			return call.Args[2], "", true
		}
	case "Wrap":
		if len(call.Args) == 4 {
			var cause string
			if id, isID := unwrapParensAndAddr(call.Args[0]).(*ast.Ident); isID {
				cause = id.Name
			}
			return call.Args[3], cause, true
		}
	}
	return nil, "", false
}

func exprLeaksErrorDetail(
	expr ast.Expr,
	causeIdent string,
	errorVars map[string]bool,
	localExprs map[string]ast.Expr,
	fmtAliases map[string]bool,
	depth int,
) (string, bool) {
	if expr == nil || depth > 4 {
		return "", false
	}

	var reason string
	var leaked bool

	ast.Inspect(expr, func(n ast.Node) bool {
		if leaked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, isSel := node.Fun.(*ast.SelectorExpr)
			if !isSel {
				return true
			}
			// Direct .Error() call anywhere inside safeMessage.
			if sel.Sel.Name == "Error" && len(node.Args) == 0 {
				reason = ".Error() call"
				leaked = true
				return false
			}
			// fmt.Sprintf / fmt.Sprint / fmt.Sprintln formatting an error value.
			if pkgIdent, isID := sel.X.(*ast.Ident); isID && fmtAliases[pkgIdent.Name] {
				startIdx := 0
				switch sel.Sel.Name {
				case "Sprintf":
					startIdx = 1
				case "Sprint", "Sprintln":
					startIdx = 0
				default:
					startIdx = -1
				}
				if startIdx >= 0 {
					for i := startIdx; i < len(node.Args); i++ {
						if errName, isErrArg := exprReferencesError(node.Args[i], causeIdent, errorVars); isErrArg {
							reason = fmt.Sprintf("%s.%s formatting error %q", pkgIdent.Name, sel.Sel.Name, errName)
							leaked = true
							return false
						}
					}
				}
			}
		case *ast.Ident:
			if rhs, hasRHS := localExprs[node.Name]; hasRHS && rhs != expr {
				if subReason, subLeaked := exprLeaksErrorDetail(rhs, causeIdent, errorVars, localExprs, fmtAliases, depth+1); subLeaked {
					reason = fmt.Sprintf("via %q: %s", node.Name, subReason)
					leaked = true
					return false
				}
			}
		}
		return true
	})

	return reason, leaked
}

func exprReferencesError(expr ast.Expr, causeIdent string, errorVars map[string]bool) (string, bool) {
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(node.Args) == 0 {
				found = ".Error()"
				return false
			}
			// Do not flag scalar helper calls like strconv.Itoa(...) unless an identifier inside is only checked directly;
			// skip inspecting arguments of non-Error calls such as len(errs).
			return false
		case *ast.SelectorExpr:
			// e.g. myStruct.err is flagged, whereas err.Code is a string field.
			if isErrorIdentName(node.Sel.Name) {
				found = node.Sel.Name
			}
			return false
		case *ast.Ident:
			if (causeIdent != "" && node.Name == causeIdent) || errorVars[node.Name] || isErrorIdentName(node.Name) {
				found = node.Name
				return false
			}
		}
		return true
	})
	return found, found != ""
}

func isErrorIdentName(name string) bool {
	tokens := splitIdentifierTokens(name)
	return slices.Contains(tokens, "err") || slices.Contains(tokens, "error") || slices.Contains(tokens, "cause")
}

// --- Rule 4: kernel/db/raw strict import allowlist ---

func checkRule4RawImportAllowlist(pf parsedGoFile) []violation {
	var out []violation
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
			out = append(out, violation{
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
	// Allow domains/<domain>/internal/store and ee/domains/<domain>/internal/store
	if len(parts) == 4 && parts[0] == "domains" && parts[1] != "" && parts[2] == "internal" && parts[3] == "store" {
		return true
	}
	return len(parts) == 5 && parts[0] == "ee" && parts[1] == "domains" && parts[2] != "" && parts[3] == "internal" && parts[4] == "store"
}

func checkRule4CrossDomainImports(pf parsedGoFile) []violation {
	ownerKey, ok := domainOwnerKeyFromRelPath(pf.relPath)
	if !ok {
		return nil
	}

	var out []violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		targetOwner, subPkg, isDomainPkg := domainTargetFromImportPath(pkgPath)
		if !isDomainPkg || targetOwner == ownerKey {
			continue
		}
		if subPkg == "public" || strings.HasPrefix(subPkg, "public/") {
			continue
		}
		pos := pf.fset.Position(imp.Pos())
		out = append(out, violation{
			Rule:    "rule4_cross_domain_import",
			File:    pf.relPath,
			Line:    pos.Line,
			Message: fmt.Sprintf("domain %q must only import peer domain %q via its public/ package, got %q", ownerKey, targetOwner, pkgPath),
		})
	}
	return out
}

func domainOwnerKeyFromRelPath(relPath string) (string, bool) {
	parts := strings.Split(relPath, "/")
	if len(parts) >= 2 && parts[0] == "domains" && parts[1] != "" {
		return "domains/" + parts[1], true
	}
	if len(parts) >= 3 && parts[0] == "ee" && parts[1] == "domains" && parts[2] != "" {
		return "ee/domains/" + parts[2], true
	}
	return "", false
}

func domainTargetFromImportPath(pkgPath string) (ownerKey, subPkg string, ok bool) {
	const (
		ossDomPrefix = modulePath + "/domains/"
		eeDomPrefix  = modulePath + "/ee/domains/"
	)
	if rest, matched := strings.CutPrefix(pkgPath, ossDomPrefix); matched && rest != "" {
		dom, after, _ := strings.Cut(rest, "/")
		return "domains/" + dom, after, true
	}
	if rest, matched := strings.CutPrefix(pkgPath, eeDomPrefix); matched && rest != "" {
		dom, after, _ := strings.Cut(rest, "/")
		return "ee/domains/" + dom, after, true
	}
	return "", "", false
}

// --- Rule 5: OSS-to-EE zero import leak ---

func checkRule5NoOSSImportsEE(pf parsedGoFile) []violation {
	if isUnderDir(pf.relPath, "ee") {
		return nil
	}
	var out []violation
	for _, imp := range pf.astFile.Imports {
		if imp.Path == nil {
			continue
		}
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if pkgPath == eeImportPrefix || strings.HasPrefix(pkgPath, eeImportPrefix+"/") {
			pos := pf.fset.Position(imp.Pos())
			out = append(out, violation{
				Rule:    "rule5_oss_no_ee_imports",
				File:    pf.relPath,
				Line:    pos.Line,
				Message: fmt.Sprintf("OSS file %q must not import proprietary EE package %q", pf.relPath, pkgPath),
			})
		}
	}
	return out
}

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
