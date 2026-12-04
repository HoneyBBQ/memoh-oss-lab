package archpolicy

import (
	"fmt"
	"go/ast"
	"slices"
	"strings"
)

// --- Rule 3: No err.Error() or fmt.Sprintf(... err ...) in apperr.New / apperr.Wrap safeMessage ---

func checkRule3NoAppErrMessageLeak(pf parsedGoFile) []Violation {
	apperrAliases := resolveImportAliases(pf.astFile, apperrImport, "apperr")
	fmtAliases := resolveImportAliases(pf.astFile, "fmt", "fmt")
	inAppErrPkg := pf.relDir == "kernel/apperr"

	var out []Violation
	for _, decl := range pf.astFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		out = append(out, inspectAppErrFunc(pf, fn, apperrAliases, fmtAliases, inAppErrPkg)...)
	}
	return out
}

func inspectAppErrFunc(
	pf parsedGoFile,
	fn *ast.FuncDecl,
	apperrAliases, fmtAliases map[string]bool,
	inAppErrPkg bool,
) []Violation {
	errorVars := make(map[string]bool)
	collectErrorTypedParams(fn.Type, errorVars)
	localExprs := make(map[string]ast.Expr)

	var out []Violation
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.FuncLit:
			collectErrorTypedParams(stmt.Type, errorVars)
		case *ast.ValueSpec:
			recordAppErrValueSpec(stmt, errorVars, localExprs)
		case *ast.AssignStmt:
			recordAppErrAssignStmt(stmt, errorVars, localExprs)
		case *ast.CallExpr:
			msgExpr, causeIdent, ok := extractAppErrSafeMessageArg(stmt, apperrAliases, inAppErrPkg)
			if !ok {
				return true
			}
			if reason, leaked := exprLeaksErrorDetail(msgExpr, causeIdent, errorVars, localExprs, fmtAliases, 0); leaked {
				out = append(out, Violation{
					Rule:    "rule3_no_error_leak_in_apperr",
					File:    pf.relPath,
					Line:    pf.fset.Position(stmt.Pos()).Line,
					Message: fmt.Sprintf("apperr safeMessage must not include internal error text (%s)", reason),
				})
			}
		}
		return true
	})
	return out
}

func recordAppErrValueSpec(stmt *ast.ValueSpec, errorVars map[string]bool, localExprs map[string]ast.Expr) {
	isErrType := exprTypeString(stmt.Type) == "error"
	for i, name := range stmt.Names {
		if isErrType {
			errorVars[name.Name] = true
		}
		if i < len(stmt.Values) {
			localExprs[name.Name] = stmt.Values[i]
		}
	}
}

func recordAppErrAssignStmt(stmt *ast.AssignStmt, errorVars map[string]bool, localExprs map[string]ast.Expr) {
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

func extractAppErrSafeMessageArg(call *ast.CallExpr, apperrAliases map[string]bool, inAppErrPkg bool) (ast.Expr, string, bool) {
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
			if subReason, subLeaked := callExprLeaksError(node, causeIdent, errorVars, fmtAliases); subLeaked {
				reason = subReason
				leaked = true
				return false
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

func callExprLeaksError(
	node *ast.CallExpr,
	causeIdent string,
	errorVars, fmtAliases map[string]bool,
) (string, bool) {
	sel, isSel := node.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", false
	}
	if sel.Sel.Name == "Error" && len(node.Args) == 0 {
		return ".Error() call", true
	}
	pkgIdent, isID := sel.X.(*ast.Ident)
	if !isID || !fmtAliases[pkgIdent.Name] {
		return "", false
	}
	var startIdx int
	switch sel.Sel.Name {
	case "Sprintf":
		startIdx = 1
	case "Sprint", "Sprintln":
		startIdx = 0
	default:
		return "", false
	}
	for i := startIdx; i < len(node.Args); i++ {
		if errName, isErrArg := exprReferencesError(node.Args[i], causeIdent, errorVars); isErrArg {
			return fmt.Sprintf("%s.%s formatting error %q", pkgIdent.Name, sel.Sel.Name, errName), true
		}
	}
	return "", false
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
	tokens := SplitIdentifierTokens(name)
	return slices.Contains(tokens, "err") || slices.Contains(tokens, "error") || slices.Contains(tokens, "cause")
}
