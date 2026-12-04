package main

import (
	"bytes"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"
	texttemplate "text/template"
)

const (
	defaultPartialsSubdir = "partials"
	defaultStylesFile     = "styles.css"
	partialsOutputPrefix  = "partials/"
)

// Options configures source discovery, shared partials, stylesheet path, output destination, and check mode.
type Options struct {
	SrcDir      string
	PartialsDir string
	StylesPath  string
	OutDir      string
	Check       bool
}

// Run compiles source email templates and either writes them to opts.OutDir or verifies zero drift in -check mode.
func Run(opts Options) error {
	if strings.TrimSpace(opts.SrcDir) == "" {
		return errors.New("emailcompile: -src directory is required")
	}
	if strings.TrimSpace(opts.OutDir) == "" {
		return errors.New("emailcompile: -out directory is required")
	}

	compiled, err := Compile(opts)
	if err != nil {
		return err
	}
	if opts.Check {
		return CheckDrift(opts.OutDir, compiled)
	}
	return WriteOutput(opts.OutDir, compiled)
}

// Compile reads source templates, partials, and styles, inlines CSS deterministically, and validates all compiled templates.
func Compile(opts Options) (map[string][]byte, error) {
	srcRoot, err := os.OpenRoot(opts.SrcDir)
	if err != nil {
		return nil, fmt.Errorf("emailcompile: open -src %q: %w", opts.SrcDir, err)
	}
	defer func() { _ = srcRoot.Close() }()

	sheet, err := loadStylesheet(srcRoot, opts.StylesPath)
	if err != nil {
		return nil, err
	}

	out := make(map[string][]byte)
	if err := compilePartials(srcRoot, opts.PartialsDir, sheet, out); err != nil {
		return nil, err
	}
	if err := compileSourceTemplates(srcRoot.FS(), sheet, out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("emailcompile: no template files found in %q", opts.SrcDir)
	}
	if err := validateCompiledTemplates(out); err != nil {
		return nil, err
	}
	return out, nil
}

// WriteOutput writes compiled template artifacts deterministically under outDir and removes stale .tmpl files.
func WriteOutput(outDir string, files map[string][]byte) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("emailcompile: create -out %q: %w", outDir, err)
	}
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		return fmt.Errorf("emailcompile: open -out %q: %w", outDir, err)
	}
	defer func() { _ = outRoot.Close() }()

	if err := removeStaleTemplates(outRoot, files); err != nil {
		return err
	}
	for _, rel := range sortedMapKeys(files) {
		parent := path.Dir(rel)
		if parent != "." && parent != "" {
			if err := outRoot.MkdirAll(parent, 0o750); err != nil {
				return fmt.Errorf("emailcompile: mkdir %q in -out: %w", parent, err)
			}
		}
		if err := outRoot.WriteFile(rel, files[rel], 0o600); err != nil {
			return fmt.Errorf("emailcompile: write %q: %w", rel, err)
		}
	}
	return nil
}

// CheckDrift compares compiled files byte-for-byte against outDir and returns an error describing any drift.
func CheckDrift(outDir string, expected map[string][]byte) error {
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("emailcompile: output directory %q does not exist (%d compiled file(s) missing)", outDir, len(expected))
		}
		return fmt.Errorf("emailcompile: open -out %q: %w", outDir, err)
	}
	defer func() { _ = outRoot.Close() }()

	actual, err := readAllOutputFiles(outRoot.FS())
	if err != nil {
		return fmt.Errorf("emailcompile: read -out %q: %w", outDir, err)
	}

	var diffs []string
	for _, rel := range sortedMapKeys(expected) {
		got, exists := actual[rel]
		if !exists {
			diffs = append(diffs, "missing: "+rel)
			continue
		}
		if !bytes.Equal(got, expected[rel]) {
			diffs = append(diffs, "modified: "+rel+"\n"+formatLineDiff(rel, got, expected[rel]))
		}
	}
	for _, rel := range sortedMapKeys(actual) {
		if _, ok := expected[rel]; !ok {
			diffs = append(diffs, "unexpected: "+rel)
		}
	}
	if len(diffs) > 0 {
		return fmt.Errorf("emailcompile: template drift detected (%d issue(s)):\n%s", len(diffs), strings.Join(diffs, "\n"))
	}
	return nil
}

func loadStylesheet(srcRoot *os.Root, explicitPath string) (stylesheet, error) {
	sheet := newStylesheet()
	if strings.TrimSpace(explicitPath) != "" {
		dir := filepath.Dir(explicitPath)
		base := filepath.Base(explicitPath)
		root, err := os.OpenRoot(dir)
		if err != nil {
			return stylesheet{}, fmt.Errorf("emailcompile: open styles dir %q: %w", dir, err)
		}
		defer func() { _ = root.Close() }()
		raw, err := root.ReadFile(base)
		if err != nil {
			return stylesheet{}, fmt.Errorf("emailcompile: read -styles %q: %w", explicitPath, err)
		}
		sheet.parse(string(raw))
		return sheet, nil
	}

	raw, err := srcRoot.ReadFile(defaultStylesFile)
	if errors.Is(err, fs.ErrNotExist) {
		return sheet, nil
	}
	if err != nil {
		return stylesheet{}, fmt.Errorf("emailcompile: read default %s: %w", defaultStylesFile, err)
	}
	sheet.parse(string(raw))
	return sheet, nil
}

func compilePartials(srcRoot *os.Root, explicitDir string, sheet stylesheet, out map[string][]byte) error {
	partialsFS, cleanup, err := openPartialsFS(srcRoot, explicitDir)
	if err != nil || partialsFS == nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}
	return walkAndCompilePartials(partialsFS, sheet, out)
}

func openPartialsFS(srcRoot *os.Root, explicitDir string) (fs.FS, func(), error) {
	if strings.TrimSpace(explicitDir) != "" {
		root, err := os.OpenRoot(explicitDir)
		if err != nil {
			return nil, nil, fmt.Errorf("emailcompile: open -partials %q: %w", explicitDir, err)
		}
		return root.FS(), func() { _ = root.Close() }, nil
	}

	info, err := srcRoot.Stat(defaultPartialsSubdir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("emailcompile: stat default partials: %w", err)
	}
	if !info.IsDir() {
		return nil, nil, nil
	}
	sub, err := fs.Sub(srcRoot.FS(), defaultPartialsSubdir)
	if err != nil {
		return nil, nil, fmt.Errorf("emailcompile: sub partials fs: %w", err)
	}
	return sub, nil, nil
}

func walkAndCompilePartials(partialsFS fs.FS, sheet stylesheet, out map[string][]byte) error {
	return fs.WalkDir(partialsFS, ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || rel == "." {
			return walkErr
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".tmpl") || strings.HasPrefix(entry.Name(), ".") {
			return nil
		}
		raw, err := fs.ReadFile(partialsFS, rel)
		if err != nil {
			return fmt.Errorf("emailcompile: read partial %q: %w", rel, err)
		}
		compiled, err := inlineHTML(string(raw), sheet)
		if err != nil {
			return fmt.Errorf("emailcompile: compile partial %q: %w", rel, err)
		}
		out[partialsOutputPrefix+rel] = []byte(compiled)
		return nil
	})
}

func compileSourceTemplates(srcFS fs.FS, sheet stylesheet, out map[string][]byte) error {
	return fs.WalkDir(srcFS, ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || rel == "." {
			return walkErr
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") || rel == defaultPartialsSubdir {
				return fs.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			return nil
		}
		return compileSingleSourceFile(srcFS, rel, sheet, out)
	})
}

func compileSingleSourceFile(srcFS fs.FS, rel string, sheet stylesheet, out map[string][]byte) error {
	switch {
	case strings.HasSuffix(rel, ".html.tmpl"):
		raw, err := fs.ReadFile(srcFS, rel)
		if err != nil {
			return fmt.Errorf("emailcompile: read %q: %w", rel, err)
		}
		compiled, err := inlineHTML(string(raw), sheet)
		if err != nil {
			return fmt.Errorf("emailcompile: compile %q: %w", rel, err)
		}
		out[rel] = []byte(compiled)
	case strings.HasSuffix(rel, ".txt.tmpl"), strings.HasSuffix(rel, ".subject.tmpl"):
		raw, err := fs.ReadFile(srcFS, rel)
		if err != nil {
			return fmt.Errorf("emailcompile: read %q: %w", rel, err)
		}
		out[rel] = slices.Clone(raw)
	}
	return nil
}

func validateCompiledTemplates(files map[string][]byte) error {
	memFS := make(fstest.MapFS, len(files))
	var partials, htmlFiles, textFiles []string

	for _, rel := range sortedMapKeys(files) {
		memFS[rel] = &fstest.MapFile{Data: files[rel]}
		switch {
		case strings.HasPrefix(rel, partialsOutputPrefix):
			partials = append(partials, rel)
		case strings.HasSuffix(rel, ".html.tmpl"):
			htmlFiles = append(htmlFiles, rel)
		case strings.HasSuffix(rel, ".txt.tmpl"), strings.HasSuffix(rel, ".subject.tmpl"):
			textFiles = append(textFiles, rel)
		}
	}

	funcs := validationStubFuncs()
	if len(partials) > 0 {
		if _, err := htmltemplate.New("partials").Funcs(funcs).ParseFS(memFS, partials...); err != nil {
			return fmt.Errorf("emailcompile: validate partials: %w", err)
		}
	}
	for _, hf := range htmlFiles {
		patterns := append(slices.Clone(partials), hf)
		if _, err := htmltemplate.New(hf).Funcs(funcs).ParseFS(memFS, patterns...); err != nil {
			return fmt.Errorf("emailcompile: validate HTML template %q: %w", hf, err)
		}
	}
	for _, tf := range textFiles {
		if _, err := texttemplate.New(tf).Funcs(funcs).ParseFS(memFS, tf); err != nil {
			return fmt.Errorf("emailcompile: validate text template %q: %w", tf, err)
		}
	}
	return nil
}

func validationStubFuncs() htmltemplate.FuncMap {
	noopStr := func(_ ...any) string { return "" }
	noopAny := func(_ ...any) any { return nil }
	noopBool := func(_ ...any) bool { return false }
	return htmltemplate.FuncMap{
		"t":                noopStr,
		"tPlural":          noopStr,
		"localizeMoney":    noopStr,
		"localizeDate":     noopStr,
		"localizeDateTime": noopStr,
		"localizeNumber":   noopStr,
		"dict":             noopAny,
		"default":          noopAny,
		"safeURL":          func(s string) htmltemplate.URL { return htmltemplate.URL(s) },   //nolint:gosec // Compile-time syntax stub only.
		"safeHTML":         func(s string) htmltemplate.HTML { return htmltemplate.HTML(s) }, //nolint:gosec // Compile-time syntax stub only.
		"markdown":         func(s string) htmltemplate.HTML { return htmltemplate.HTML(s) }, //nolint:gosec // Compile-time syntax stub only.
		"join":             noopStr,
		"upper":            noopStr,
		"lower":            noopStr,
		"trim":             noopStr,
		"replace":          noopStr,
		"hasPrefix":        noopBool,
		"hasSuffix":        noopBool,
		"contains":         noopBool,
		"add":              func(a, b int) int { return a + b },
		"sub":              func(a, b int) int { return a - b },
		"mul":              func(a, b int) int { return a * b },
		"div":              func(a, _ int) int { return a },
	}
}

func removeStaleTemplates(outRoot *os.Root, expected map[string][]byte) error {
	existing, err := readAllOutputFiles(outRoot.FS())
	if err != nil {
		return fmt.Errorf("emailcompile: scan -out for stale files: %w", err)
	}
	for _, rel := range sortedMapKeys(existing) {
		if !strings.HasSuffix(rel, ".tmpl") {
			continue
		}
		if _, ok := expected[rel]; !ok {
			if err := outRoot.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("emailcompile: remove stale %q: %w", rel, err)
			}
		}
	}
	return nil
}

func readAllOutputFiles(fsys fs.FS) (map[string][]byte, error) {
	files := make(map[string][]byte)
	err := fs.WalkDir(fsys, ".", func(rel string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || rel == "." {
			return walkErr
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(entry.Name(), ".") {
			return nil
		}
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		files[rel] = data
		return nil
	})
	return files, err
}

func formatLineDiff(rel string, actual, expected []byte) string {
	gotLines := strings.Split(string(actual), "\n")
	wantLines := strings.Split(string(expected), "\n")
	maxLines := max(len(gotLines), len(wantLines))

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s (on disk)\n+++ %s (compiled)\n", rel, rel)
	shown := 0
	for i := range maxLines {
		var gotLine, wantLine string
		hasGot, hasWant := i < len(gotLines), i < len(wantLines)
		if hasGot {
			gotLine = gotLines[i]
		}
		if hasWant {
			wantLine = wantLines[i]
		}
		if hasGot == hasWant && gotLine == wantLine {
			continue
		}
		fmt.Fprintf(&sb, "@@ line %d @@\n", i+1)
		if hasGot {
			fmt.Fprintf(&sb, "-%s\n", gotLine)
		}
		if hasWant {
			fmt.Fprintf(&sb, "+%s\n", wantLine)
		}
		shown++
		if shown >= 10 {
			sb.WriteString("... (diff truncated)\n")
			break
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
