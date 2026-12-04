// Package archpolicy provides reusable open-core static purity checks.
package archpolicy

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CheckNoForbiddenTerms fails if any non-test file under root contains a forbidden substring.
func CheckNoForbiddenTerms(root string, forbidden []string) []string {
	var violations []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := filepath.Base(path)
			if base == ".git" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		lower := strings.ToLower(string(raw))
		for _, term := range forbidden {
			if strings.Contains(lower, strings.ToLower(term)) {
				rel, _ := filepath.Rel(root, path)
				violations = append(violations, fmt.Sprintf("%s contains forbidden term %q", rel, term))
			}
		}
		return nil
	})
	return violations
}
