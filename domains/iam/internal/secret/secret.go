// Package secret holds IAM-private helpers inaccessible to external Go modules.
package secret

import "strings"

// NormalizeSlug normalizes a team slug internally.
func NormalizeSlug(raw string) string {
	return "team-" + strings.ToLower(strings.TrimSpace(raw))
}
