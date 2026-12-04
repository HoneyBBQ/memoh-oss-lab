package policy_test

import (
	"fmt"
	"go/ast"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/felinics/memoh/v2/archpolicy"
)

const ruleKernelNoBusinessNouns = "rule1_kernel_no_business_nouns"

var (
	forbiddenKernelNouns = []string{
		"bot",
		"conversation",
		"channel",
		"billing",
		"invoice",
		"wallet",
		"waitlist",
		"sandbox",
		"memoh",
	}

	benignBotWords = []string{
		"both",
		"bottom",
		"bottoms",
		"bottle",
		"bottles",
	}

	forbiddenKernelLiteralPrefixes = []string{
		"billing.",
		"support.",
		"ops.",
		"audit.",
		"telegram.",
	}

	forbiddenKernelLiteralTokens = []string{
		"billing",
		"stripe",
		"airwallex",
		"telegram",
		"invoice",
		"invoices",
		"wallet",
		"wallets",
		"waitlist",
		"sandbox",
		"sandboxes",
	}
)

// --- Rule 1: kernel/ zero business nouns ---

func checkRule1KernelAST(pf parsedGoFile) []archpolicy.Violation {
	var out []archpolicy.Violation
	checkStrings := !strings.HasSuffix(pf.relPath, "_test.go")

	// Prevent ImportSpec.Name from being visited twice while still checking explicit import aliases.
	for _, imp := range pf.astFile.Imports {
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			if noun, bad := findForbiddenKernelNoun(imp.Name.Name); bad {
				pos := pf.fset.Position(imp.Name.Pos())
				out = append(out, archpolicy.Violation{
					Rule:    ruleKernelNoBusinessNouns,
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
		switch node := n.(type) {
		case *ast.Ident:
			if noun, bad := findForbiddenKernelNoun(node.Name); bad {
				pos := pf.fset.Position(node.Pos())
				out = append(out, archpolicy.Violation{
					Rule:    ruleKernelNoBusinessNouns,
					File:    pf.relPath,
					Line:    pos.Line,
					Message: fmt.Sprintf("identifier %q in kernel contains domain-specific noun %q", node.Name, noun),
				})
			}
		case *ast.BasicLit:
			if !checkStrings || node.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(node.Value)
			if err != nil {
				return true
			}
			if term, bad := findForbiddenKernelStringLiteral(val); bad {
				pos := pf.fset.Position(node.Pos())
				out = append(out, archpolicy.Violation{
					Rule:    ruleKernelNoBusinessNouns,
					File:    pf.relPath,
					Line:    pos.Line,
					Message: fmt.Sprintf("string literal %q in kernel contains domain-specific term %q", val, term),
				})
			}
		}
		return true
	})

	return out
}

func findForbiddenKernelNoun(s string) (string, bool) {
	lower := strings.ToLower(s)
	tokens := archpolicy.SplitIdentifierTokens(s)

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

func findForbiddenKernelStringLiteral(s string) (string, bool) {
	lower := strings.ToLower(s)
	for _, prefix := range forbiddenKernelLiteralPrefixes {
		if containsBoundaryPrefix(lower, prefix) {
			return prefix, true
		}
	}
	for _, tok := range archpolicy.SplitIdentifierTokens(s) {
		if slices.Contains(forbiddenKernelLiteralTokens, tok) {
			return tok, true
		}
	}
	return "", false
}

func containsBoundaryPrefix(lower, prefix string) bool {
	for offset := 0; offset < len(lower); {
		rel := strings.Index(lower[offset:], prefix)
		if rel < 0 {
			return false
		}
		idx := offset + rel
		if idx == 0 {
			return true
		}
		prev := rune(lower[idx-1])
		if !unicode.IsLetter(prev) && !unicode.IsDigit(prev) {
			return true
		}
		offset = idx + 1
	}
	return false
}
