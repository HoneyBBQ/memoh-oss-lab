package policy_test

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	forbiddenOSSDocTermsRe = regexp.MustCompile(
		`(?i:(?:^|[^a-z0-9])(ragdoll|airwallex|stripe|telegram|billing|authentik|copybara|svix|emailcompile|memoh\s+1\.0)(?:$|[^a-z0-9]))|(?:^|[^a-zA-Z0-9])(Resend)(?:$|[^a-zA-Z0-9])|(?i:(?:^|[^a-z0-9_-])(cloud/|cloud\.mk))`,
	)
	markdownInlineCodeRe = regexp.MustCompile("`[^`]*`")
	markdownLinkRe       = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\r\n]+)\)`)

	expectedOSSDocsGuides = []string{
		"docs/authentication.md",
		"docs/notifications-and-inbox.md",
		"docs/self-hosting.md",
	}
)

type docsViolation struct {
	file    string
	line    int
	message string
}

type markdownLinkRef struct {
	line   int
	target string
}

func TestDocsPolicy(t *testing.T) {
	t.Parallel()

	root, err := os.OpenRoot("..")
	if err != nil {
		t.Fatalf("open OSS root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	t.Run("Rule1_OSSSourceNoCJK", func(t *testing.T) {
		t.Parallel()
		for _, v := range checkOSSSourceNoCJK(t, root) {
			t.Errorf("%s:%d: %s", v.file, v.line, v.message)
		}
	})

	t.Run("Rule2_OSSDocsEnglishOnly", func(t *testing.T) {
		t.Parallel()
		for _, v := range checkOSSDocsEnglishOnly(t, root) {
			t.Errorf("%s:%d: %s", v.file, v.line, v.message)
		}
	})

	t.Run("Rule3_OSSDocsNoCommercialLeaks", func(t *testing.T) {
		t.Parallel()
		for _, v := range checkOSSDocsNoCommercialLeaks(t, root) {
			t.Errorf("%s:%d: %s", v.file, v.line, v.message)
		}
	})

	t.Run("Rule4_OSSDocsNoBrokenRelativeLinks", func(t *testing.T) {
		t.Parallel()
		for _, v := range checkMarkdownRelativeLinks(t, root, nil) {
			t.Errorf("%s:%d: %s", v.file, v.line, v.message)
		}
	})

	t.Run("Rule5_OSSDocsStrictThreeGuides", func(t *testing.T) {
		t.Parallel()
		for _, v := range checkOSSDocsStrictThreeGuides(t, root) {
			t.Errorf("%s: %s", v.file, v.message)
		}
	})
}

func TestDocsPolicyFixtures(t *testing.T) {
	t.Parallel()

	if !hasCJKRune("hello \u4e2d\u6587 world") {
		t.Error("expected hasCJKRune to detect CJK characters")
	}
	if hasCJKRune("pure English ASCII and punctuation — 100%") {
		t.Error("unexpected CJK match on pure English string")
	}

	if !isLocalizedMarkdownMirror("README_CN.md") || !isLocalizedMarkdownMirror("docs/guide_CN.md") || !isLocalizedMarkdownMirror("docs/guide.zh-CN.md") {
		t.Error("expected explicit Chinese mirror suffixes to be recognized")
	}
	if isLocalizedMarkdownMirror("README.md") || isLocalizedMarkdownMirror("docs/self-hosting.md") {
		t.Error("unexpected localized mirror match on primary English docs")
	}

	for _, sample := range []string{
		"Powered by Ragdoll internal control plane",
		"Configure Airwallex or Stripe webhooks",
		"Telegram Forum Topic bridge",
		"See billing/v1 for details",
		"Set up Authentik OIDC",
		"Edit cloud/domains/ops",
		"Run cloud.mk targets",
		"Synced via Copybara",
		"Migrating from Memoh 1.0",
		"Deliver via Resend API with Svix webhooks",
		"Compile HTML via emailcompile",
	} {
		if match := findForbiddenOSSDocTerm(sample); match == "" {
			t.Errorf("expected forbidden term detection for %q", sample)
		}
	}

	for _, clean := range []string{
		"Self-hosted Memoh 2.0 platform with PostgreSQL 18",
		"Generic OIDC provider (Keycloak, Okta, Zitadel)",
		"Configure personal inbox templates and locale overrides",
		"Operators can resend a pending team invitation",
	} {
		if match := findForbiddenOSSDocTerm(clean); match != "" {
			t.Errorf("unexpected forbidden term %q in clean text %q", match, clean)
		}
	}

	links := extractRelativeLinks("See [Guide](docs/self-hosting.md#ports) and [Web](https://example.com) and `[Fake](missing.md)` and [Anchor](#top)")
	if len(links) != 1 || links[0].target != "docs/self-hosting.md#ports" {
		t.Errorf("unexpected extracted links: %+v", links)
	}

	t.Run("strict_three_guides_invariant", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureFile(t, dir, "docs/authentication.md", "# Auth\n")
		writeFixtureFile(t, dir, "docs/notifications-and-inbox.md", "# Inbox\n")
		writeFixtureFile(t, dir, "docs/self-hosting.md", "# Self-Hosting\n")

		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatalf("open temp root: %v", err)
		}
		t.Cleanup(func() { _ = root.Close() })

		if got := checkOSSDocsStrictThreeGuides(t, root); len(got) != 0 {
			t.Fatalf("expected 0 violations for exact 3 guides, got %+v", got)
		}

		writeFixtureFile(t, dir, "docs/email-customization.md", "# Extra\n")
		if got := checkOSSDocsStrictThreeGuides(t, root); len(got) == 0 {
			t.Fatal("expected violation when extra guide is added to docs/")
		}
	})
}

func checkOSSSourceNoCJK(t *testing.T, root *os.Root) []docsViolation {
	t.Helper()
	var violations []docsViolation
	err := walkOSSFiles(root, func(rel string) error {
		if !isCheckedOSSSourceFile(rel) || isExemptOSSSourceCJK(rel) {
			return nil
		}
		data, rerr := root.ReadFile(rel)
		if rerr != nil {
			return rerr
		}
		lineNo := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			lineNo++
			if hasCJKRune(line) {
				violations = append(violations, docsViolation{
					file:    rel,
					line:    lineNo,
					message: "non-test OSS source file must not contain CJK characters",
				})
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk OSS source files: %v", err)
	}
	return violations
}

func checkOSSDocsEnglishOnly(t *testing.T, root *os.Root) []docsViolation {
	t.Helper()
	var violations []docsViolation
	err := walkOSSFiles(root, func(rel string) error {
		if !strings.HasSuffix(rel, ".md") || isLocalizedMarkdownMirror(rel) {
			return nil
		}
		data, rerr := root.ReadFile(rel)
		if rerr != nil {
			return rerr
		}
		lineNo := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			lineNo++
			if hasCJKRune(line) {
				violations = append(violations, docsViolation{
					file:    rel,
					line:    lineNo,
					message: "OSS primary Markdown documentation must be English-only (only README_CN.md / *_CN.md / *.zh-CN.md may contain CJK)",
				})
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk OSS markdown files: %v", err)
	}
	return violations
}

func checkOSSDocsNoCommercialLeaks(t *testing.T, root *os.Root) []docsViolation {
	t.Helper()
	var violations []docsViolation
	err := walkOSSFiles(root, func(rel string) error {
		if !strings.HasSuffix(rel, ".md") {
			return nil
		}
		data, rerr := root.ReadFile(rel)
		if rerr != nil {
			return rerr
		}
		lineNo := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			lineNo++
			if term := findForbiddenOSSDocTerm(line); term != "" {
				violations = append(violations, docsViolation{
					file:    rel,
					line:    lineNo,
					message: "OSS Markdown file leaks forbidden internal/commercial term " + term,
				})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk OSS markdown files for leaks: %v", err)
	}
	return violations
}

func checkMarkdownRelativeLinks(t *testing.T, root *os.Root, include func(rel string) bool) []docsViolation {
	t.Helper()
	var violations []docsViolation
	err := walkOSSFiles(root, func(rel string) error {
		if !strings.HasSuffix(rel, ".md") {
			return nil
		}
		if include != nil && !include(rel) {
			return nil
		}
		data, rerr := root.ReadFile(rel)
		if rerr != nil {
			return rerr
		}
		for _, ref := range extractRelativeLinks(string(data)) {
			cleanPath := stripLinkSuffix(ref.target)
			if cleanPath == "" {
				continue
			}
			resolved := path.Clean(path.Join(path.Dir(rel), cleanPath))
			if resolved == ".." || strings.HasPrefix(resolved, "../") || path.IsAbs(resolved) {
				violations = append(violations, docsViolation{
					file:    rel,
					line:    ref.line,
					message: "relative Markdown link escapes repository root: " + ref.target,
				})
				continue
			}
			if _, statErr := root.Stat(resolved); statErr != nil {
				violations = append(violations, docsViolation{
					file:    rel,
					line:    ref.line,
					message: "broken relative Markdown link " + ref.target + " (resolved: " + resolved + ")",
				})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk markdown files for links: %v", err)
	}
	return violations
}

func walkOSSFiles(root *os.Root, visit func(rel string) error) error {
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || name == "." {
			return walkErr
		}
		if entry.IsDir() {
			base := entry.Name()
			if strings.HasPrefix(base, ".") || base == "node_modules" || base == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		return visit(name)
	})
}

func isCheckedOSSSourceFile(rel string) bool {
	base := path.Base(rel)
	if base == "Makefile" {
		return true
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".go", ".proto", ".sql", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml", ".sh":
		return true
	default:
		return false
	}
}

func isExemptOSSSourceCJK(rel string) bool {
	if strings.HasSuffix(rel, "_test.go") {
		return true
	}
	// Localized i18n JSON bundles under locales/ intentionally contain non-ASCII translations.
	return strings.Contains(rel, "locales/") && strings.HasSuffix(rel, ".json")
}

func isLocalizedMarkdownMirror(rel string) bool {
	base := path.Base(rel)
	return base == "README_CN.md" || strings.HasSuffix(base, "_CN.md") || strings.HasSuffix(base, ".zh-CN.md")
}

func hasCJKRune(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

func checkOSSDocsStrictThreeGuides(t *testing.T, root *os.Root) []docsViolation {
	t.Helper()
	var found []string
	err := fs.WalkDir(root.FS(), "docs", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || name == "docs" {
			return walkErr
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type().IsRegular() {
			found = append(found, name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk OSS docs/: %v", err)
	}

	var violations []docsViolation
	for _, rel := range found {
		if !slices.Contains(expectedOSSDocsGuides, rel) {
			violations = append(violations, docsViolation{
				file:    rel,
				message: "unexpected file in OSS docs/ (must strictly contain only the 3 pure-English self-hosting guides)",
			})
		}
	}
	for _, expected := range expectedOSSDocsGuides {
		if !slices.Contains(found, expected) {
			violations = append(violations, docsViolation{
				file:    expected,
				message: "missing required OSS self-hosting guide",
			})
		}
	}
	return violations
}

func findForbiddenOSSDocTerm(line string) string {
	match := forbiddenOSSDocTermsRe.FindStringSubmatch(line)
	if match == nil {
		return ""
	}
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	return ""
}

func extractRelativeLinks(content string) []markdownLinkRef {
	var refs []markdownLinkRef
	inFence := false
	lineNo := 0
	for rawLine := range strings.SplitSeq(content, "\n") {
		lineNo++
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		cleaned := markdownInlineCodeRe.ReplaceAllString(rawLine, "")
		for _, match := range markdownLinkRe.FindAllStringSubmatch(cleaned, -1) {
			target := normalizeLinkTarget(match[1])
			if target == "" || isExternalOrAnchorLink(target) {
				continue
			}
			refs = append(refs, markdownLinkRef{line: lineNo, target: target})
		}
	}
	return refs
}

func normalizeLinkTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func isExternalOrAnchorLink(target string) bool {
	lower := strings.ToLower(target)
	for _, prefix := range []string{"http://", "https://", "mailto:", "tel:", "#"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func stripLinkSuffix(target string) string {
	if i := strings.IndexAny(target, "#?"); i >= 0 {
		return target[:i]
	}
	return target
}
