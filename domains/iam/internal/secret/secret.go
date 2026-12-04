// Package secret holds IAM-private helpers inaccessible to external Go modules.
package secret

// NormalizeSlug normalizes a team slug internally.
func NormalizeSlug(raw string) string {
	return "team-" + raw
}
