package main

import (
	"bytes"
	htmltemplate "html/template"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/felinics/memoh/v2/kernel/i18n"
)

const sampleStylesCSS = `
/* Base typography and canvas */
body {
  margin: 0;
  padding: 0;
  background-color: #ffffff;
  color: #52525b;
  font-size: 15px;
}

.email-body {
  background-color: #ffffff;
}

table[role="presentation"] {
  border-collapse: collapse;
}

.container {
  max-width: 600px;
  padding: 32px 24px;
}

h1.heading {
  font-size: 22px;
  font-weight: 600;
  color: #18181b;
}

.btn {
  display: inline-block;
  background-color: #18181b;
  color: #ffffff;
  padding: 12px 28px;
  border-radius: 8px;
  text-decoration: none;
}

.detail-table td {
  padding: 8px 0;
  border-bottom: 1px solid #f4f4f5;
}

.detail-label {
  width: 128px;
  color: #71717a;
}

.detail-value {
  color: #18181b;
}

@media only screen and (max-width: 600px) {
  .container {
    width: 100% !important;
    padding: 20px 16px !important;
  }
}

@media (prefers-color-scheme: dark) {
  .email-body {
    background-color: #09090b !important;
    color: #d4d4d8 !important;
  }
  .btn {
    background-color: #fafafa !important;
    color: #18181b !important;
  }
}
`

func TestTableRangeNoFosterParenting(t *testing.T) {
	t.Parallel()

	sheet := newStylesheet()
	sheet.parse(sampleStylesCSS)

	src := `{{ define "partials/detail_table.tmpl" }}
<table role="presentation" class="detail-table" width="100%">
  <tbody>
    {{ range .Items }}
    <tr>
      <td class="detail-label">{{ .Label }}</td>
      <td class="detail-value">{{ .Value }}</td>
    </tr>
    {{ end }}
  </tbody>
</table>
{{ end }}`

	compiled, err := inlineHTML(src, sheet)
	if err != nil {
		t.Fatalf("inlineHTML: %v", err)
	}

	tbodyStart := strings.Index(compiled, "<tbody>")
	rangePos := strings.Index(compiled, "{{ range .Items }}")
	trStart := strings.Index(compiled, "<tr>")
	trEnd := strings.Index(compiled, "</tr>")
	endPos := strings.Index(compiled, "{{ end }}")
	tbodyEnd := strings.Index(compiled, "</tbody>")

	if tbodyStart < 0 || rangePos < 0 || trStart < 0 || trEnd < 0 || endPos < 0 || tbodyEnd < 0 {
		t.Fatalf("missing expected structure in compiled output:\n%s", compiled)
	}
	if tbodyStart >= rangePos || rangePos >= trStart || trEnd >= endPos || endPos >= tbodyEnd {
		t.Fatalf("HTML5 foster parenting detected! indices: tbody=%d range=%d tr=%d /tr=%d end=%d /tbody=%d\noutput:\n%s",
			tbodyStart, rangePos, trStart, trEnd, endPos, tbodyEnd, compiled)
	}

	// Both descendant rule (.detail-table td) AND element class (.detail-label / .detail-value) must be inlined!
	if !strings.Contains(compiled, "padding:8px 0") || !strings.Contains(compiled, "width:128px") || !strings.Contains(compiled, "color:#71717a") {
		t.Fatalf("expected descendant + class styles inlined onto td:\n%s", compiled)
	}
	if !strings.Contains(compiled, "border-collapse:collapse") {
		t.Fatalf("expected attribute selector style on table:\n%s", compiled)
	}
	// Non-@media classes should be stripped cleanly.
	if strings.Contains(compiled, `class="detail-label"`) || strings.Contains(compiled, `class="detail-table"`) {
		t.Fatalf("expected non-@media classes to be stripped:\n%s", compiled)
	}
}

func TestAttributesConditionalsAndMediaPreservation(t *testing.T) {
	t.Parallel()

	sheet := newStylesheet()
	sheet.parse(sampleStylesCSS)

	src := `<!DOCTYPE html>
<html lang="{{ .Locale }}" dir="{{ .Dir }}">
<head>
  <meta charset="utf-8">
  <title>{{ t "auth.otp.subject" "code" .Code }}</title>
</head>
<body class="email-body">
  <table role="presentation" class="container">
    <tr>
      <td>
        <h1 class="heading" style="color: #000000">{{ t "auth.otp.title" }}</h1>
        {{ if .Show }}
        <a class="btn" href="{{ .URL }}" title="{{ t "cta.open" }}">{{ t "cta.label" }}</a>
        {{ end }}
        <div {{ if .Wide }}data-wide="1"{{ end }}>ok</div>
      </td>
    </tr>
  </table>
</body>
</html>`

	compiled, err := inlineHTML(src, sheet)
	if err != nil {
		t.Fatalf("inlineHTML: %v", err)
	}

	// Verify title Go action was NOT HTML-escaped into comment syntax.
	if !strings.Contains(compiled, `<title>{{ t "auth.otp.subject" "code" .Code }}</title>`) {
		t.Fatalf("title Go action corrupted:\n%s", compiled)
	}
	// Verify href, quoted title action, and inline style on .btn are preserved.
	if !strings.Contains(compiled, `href="{{ .URL }}"`) {
		t.Fatalf("href Go action corrupted:\n%s", compiled)
	}
	if !strings.Contains(compiled, `title="{{ t "cta.open" }}"`) {
		t.Fatalf("title attribute Go action corrupted:\n%s", compiled)
	}
	if !strings.Contains(compiled, `background-color:#18181b`) || !strings.Contains(compiled, `padding:12px 28px`) {
		t.Fatalf("btn styles not inlined:\n%s", compiled)
	}
	// Inline style color:#000000 must override stylesheet color:#18181b on h1.heading.
	if !strings.Contains(compiled, `font-size:22px;font-weight:600;color:#000000`) {
		t.Fatalf("inline style did not win cascade over stylesheet:\n%s", compiled)
	}
	// Conditional attribute inside open tag restored without trailing ="".
	if !strings.Contains(compiled, `{{ if .Wide }} data-wide="1" {{ end }}`) && !strings.Contains(compiled, `{{ if .Wide }}`) {
		t.Fatalf("tag-level conditional corrupted:\n%s", compiled)
	}
	if strings.Contains(compiled, `=""`) {
		t.Fatalf("stray boolean attribute suffix found:\n%s", compiled)
	}
	// @media rules preserved in <style> AND their classes kept on elements.
	if !strings.Contains(compiled, `@media (prefers-color-scheme: dark)`) || !strings.Contains(compiled, `@media only screen and (max-width: 600px)`) {
		t.Fatalf("@media rules not preserved:\n%s", compiled)
	}
	if !strings.Contains(compiled, `class="email-body"`) || !strings.Contains(compiled, `class="container"`) || !strings.Contains(compiled, `class="btn"`) {
		t.Fatalf("classes referenced by @media must be preserved:\n%s", compiled)
	}
	if strings.Contains(compiled, `class="heading"`) {
		t.Fatalf("non-@media class heading should be stripped:\n%s", compiled)
	}
}

func TestEndToEndCompileExecuteAndDriftCheck(t *testing.T) {
	t.Parallel()

	srcDir := t.TempDir()
	partialsDir := filepath.Join(srcDir, "partials")
	outDir := t.TempDir()

	if err := os.MkdirAll(partialsDir, 0o750); err != nil {
		t.Fatalf("mkdir partials: %v", err)
	}
	writeTestFile(t, filepath.Join(srcDir, "styles.css"), sampleStylesCSS)
	writeTestFile(t, filepath.Join(partialsDir, "layout.tmpl"), `{{ define "partials/layout.tmpl" }}<!DOCTYPE html>
<html lang="{{ .Locale }}" dir="{{ .Dir }}">
<head><meta charset="utf-8"><title>{{ .Subject }}</title></head>
<body class="email-body">
  <table role="presentation" class="container" width="600">
    <tr><td>{{ block "body" . }}{{ end }}</td></tr>
  </table>
</body>
</html>{{ end }}`)
	writeTestFile(t, filepath.Join(partialsDir, "button.tmpl"), `{{ define "partials/button.tmpl" }}<a class="btn" href="{{ .URL }}">{{ .Label }}</a>{{ end }}`)
	writeTestFile(t, filepath.Join(partialsDir, "detail_table.tmpl"), `{{ define "partials/detail_table.tmpl" }}
<table role="presentation" class="detail-table">
  <tbody>
  {{ range .Items }}
    <tr>
      <td class="detail-label">{{ .Label }}</td>
      <td class="detail-value">{{ .Value }}</td>
    </tr>
  {{ end }}
  </tbody>
</table>
{{ end }}`)

	writeTestFile(t, filepath.Join(srcDir, "auth.otp.v1.html.tmpl"), `{{ template "partials/layout.tmpl" . }}
{{ define "body" }}
  <h1 class="heading">{{ t "auth.otp.title" }}</h1>
  <p>{{ t "auth.otp.expires" "minutes" .ExpiryMinutes }}</p>
  {{ template "partials/detail_table.tmpl" . }}
  {{ template "partials/button.tmpl" .Button }}
{{ end }}`)
	writeTestFile(t, filepath.Join(srcDir, "auth.otp.v1.txt.tmpl"), `{{ t "auth.otp.title" }}: {{ .Code }}`)
	writeTestFile(t, filepath.Join(srcDir, "auth.otp.v1.subject.tmpl"), `{{ t "auth.otp.subject" "code" .Code }}`)

	// Run CLI write mode twice and confirm byte-for-byte determinism.
	var stderr bytes.Buffer
	args := []string{"-src", srcDir, "-out", outDir}
	if err := runCLI(args, &stderr); err != nil {
		t.Fatalf("first runCLI: %v (%s)", err, stderr.String())
	}

	firstSnapshot, err := readAllOutputFiles(os.DirFS(outDir))
	if err != nil {
		t.Fatalf("read first snapshot: %v", err)
	}
	if runErr := runCLI(args, &stderr); runErr != nil {
		t.Fatalf("second runCLI: %v", runErr)
	}
	secondSnapshot, err := readAllOutputFiles(os.DirFS(outDir))
	if err != nil {
		t.Fatalf("read second snapshot: %v", err)
	}
	if len(firstSnapshot) != len(secondSnapshot) {
		t.Fatalf("snapshot length mismatch: %d vs %d", len(firstSnapshot), len(secondSnapshot))
	}
	for k, v := range firstSnapshot {
		if !bytes.Equal(v, secondSnapshot[k]) {
			t.Fatalf("non-deterministic output for %s", k)
		}
	}

	// Verify subject and txt templates have NO HTML comment header.
	if strings.Contains(string(firstSnapshot["auth.otp.v1.subject.tmpl"]), "Code generated") {
		t.Fatalf("subject template must not contain generated comment header: %q", string(firstSnapshot["auth.otp.v1.subject.tmpl"]))
	}
	if strings.Contains(string(firstSnapshot["auth.otp.v1.txt.tmpl"]), "Code generated") {
		t.Fatalf("txt template must not contain generated comment header: %q", string(firstSnapshot["auth.otp.v1.txt.tmpl"]))
	}

	// Execute compiled HTML template with real i18n.Catalog to verify rendered email output!
	cat, err := i18n.LoadCatalogFS(fstest.MapFS{
		"locales/en-US.json": {Data: []byte(`{
			"auth.otp.title": "Verification code",
			"auth.otp.subject": "Your code is {code}",
			"auth.otp.expires": "Expires in {minutes} minutes"
		}`)},
	}, "locales")
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	tpl, err := htmltemplate.New("auth.otp.v1.html.tmpl").
		Funcs(cat.TemplateFuncs("en-US")).
		ParseFS(os.DirFS(outDir), "partials/*.tmpl", "auth.otp.v1.html.tmpl")
	if err != nil {
		t.Fatalf("parse compiled dist templates: %v", err)
	}
	var rendered bytes.Buffer
	err = tpl.ExecuteTemplate(&rendered, "auth.otp.v1.html.tmpl", map[string]any{
		"Locale":        "en-US",
		"Dir":           "ltr",
		"Subject":       "Your code is 123456",
		"ExpiryMinutes": 10,
		"Items": []map[string]string{
			{"Label": "Code", "Value": "123456"},
		},
		"Button": map[string]string{
			"URL":   "https://example.com/verify",
			"Label": "Verify",
		},
	})
	if err != nil {
		t.Fatalf("execute compiled template: %v", err)
	}
	htmlOut := rendered.String()
	if !strings.HasPrefix(htmlOut, "<!DOCTYPE html>") {
		t.Fatalf("rendered HTML must start directly with <!DOCTYPE html>, got prefix: %q", htmlOut[:min(60, len(htmlOut))])
	}
	for _, want := range []string{
		"Verification code",
		"Expires in 10 minutes",
		"123456",
		`href="https://example.com/verify"`,
		"background-color:#18181b",
		"width:128px",
		"@media (prefers-color-scheme: dark)",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("rendered email missing %q:\n%s", want, htmlOut)
		}
	}

	// -check mode passes when clean.
	checkArgs := []string{"-src", srcDir, "-out", outDir, "-check"}
	if err := runCLI(checkArgs, &stderr); err != nil {
		t.Fatalf("-check failed on clean output: %v", err)
	}

	// Mutating 1 byte causes -check to fail with diff.
	targetFile := filepath.Join(outDir, "auth.otp.v1.html.tmpl")
	mutated := append(bytes.Clone(firstSnapshot["auth.otp.v1.html.tmpl"]), '!')
	writeTestFile(t, targetFile, string(mutated))
	checkErr := runCLI(checkArgs, &stderr)
	if checkErr == nil || !strings.Contains(checkErr.Error(), "modified: auth.otp.v1.html.tmpl") {
		t.Fatalf("expected modified drift error after 1-byte mutation, got %v", checkErr)
	}

	// Restore file, add an unexpected extra file -> -check catches it, write mode prunes it.
	writeTestFile(t, targetFile, string(firstSnapshot["auth.otp.v1.html.tmpl"]))
	extraFile := filepath.Join(outDir, "stale.html.tmpl")
	writeTestFile(t, extraFile, "stale")
	checkErr = runCLI(checkArgs, &stderr)
	if checkErr == nil || !strings.Contains(checkErr.Error(), "unexpected: stale.html.tmpl") {
		t.Fatalf("expected unexpected file drift error, got %v", checkErr)
	}
	if err := runCLI(args, &stderr); err != nil {
		t.Fatalf("rewrite to prune stale: %v", err)
	}
	if _, statErr := os.Stat(extraFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale.html.tmpl to be removed, stat err = %v", statErr)
	}
	if err := runCLI(checkArgs, &stderr); err != nil {
		t.Fatalf("-check after prune failed: %v", err)
	}
}

func TestExternalPartialsStylesAndSyntaxErrorRejection(t *testing.T) {
	t.Parallel()

	sharedDir := t.TempDir()
	sharedPartials := filepath.Join(sharedDir, "partials")
	if err := os.MkdirAll(sharedPartials, 0o750); err != nil {
		t.Fatalf("mkdir shared partials: %v", err)
	}
	sharedStyles := filepath.Join(sharedDir, "styles.css")
	writeTestFile(t, sharedStyles, sampleStylesCSS)
	writeTestFile(t, filepath.Join(sharedPartials, "button.tmpl"), `{{ define "partials/button.tmpl" }}<a class="btn" href="{{ .URL }}">{{ .Label }}</a>{{ end }}`)

	extSrc := t.TempDir()
	extOut := t.TempDir()
	writeTestFile(t, filepath.Join(extSrc, "notice.v1.html.tmpl"), `<h1 class="heading">{{ .Title }}</h1>{{ template "partials/button.tmpl" . }}`)
	writeTestFile(t, filepath.Join(extSrc, "notice.v1.subject.tmpl"), `{{ .Title }}`)

	err := Run(Options{
		SrcDir:      extSrc,
		PartialsDir: sharedPartials,
		StylesPath:  sharedStyles,
		OutDir:      extOut,
	})
	if err != nil {
		t.Fatalf("Run with external partials/styles: %v", err)
	}
	if err := Run(Options{
		SrcDir:      extSrc,
		PartialsDir: sharedPartials,
		StylesPath:  sharedStyles,
		OutDir:      extOut,
		Check:       true,
	}); err != nil {
		t.Fatalf("Check with external partials/styles: %v", err)
	}

	// Broken Go template syntax must fail Compile immediately.
	badSrc := t.TempDir()
	writeTestFile(t, filepath.Join(badSrc, "broken.html.tmpl"), `<p>{{ if .MissingEnd }}oops</p>`)
	if _, err := Compile(Options{SrcDir: badSrc}); err == nil {
		t.Fatal("expected syntax validation error for broken template")
	}

	// Unclosed Go template action must fail Compile immediately.
	unclosedSrc := t.TempDir()
	writeTestFile(t, filepath.Join(unclosedSrc, "unclosed.html.tmpl"), `<p>{{ .Oops</p>`)
	if _, err := Compile(Options{SrcDir: unclosedSrc}); err == nil {
		t.Fatal("expected unclosed Go action error")
	}
}

func TestCSSSpecificityInlineStyleAndTableRowFragment(t *testing.T) {
	t.Parallel()

	sheet := newStylesheet()
	sheet.parse(`
		p { color: #111111; margin: 0; }
		.quote-block > p { color: #222222; }
		.quote-block p.lead { color: #333333; font-weight: 600; }
		.note { color: #444444 !important; }
		td.cell { padding: 4px 8px; }
	`)

	doc := `<!DOCTYPE html>
<html>
<head>
  <style>
    .extra { font-size: 13px; }
    @media (prefers-color-scheme: dark) {
      .extra { color: #eeeeee !important; }
    }
  </style>
</head>
<body>
  <div class="quote-block">
    <p class="lead extra">Lead paragraph</p>
    <p class="note" style="color: #999999">Important beats inline</p>
  </div>
</body>
</html>`

	compiledDoc, err := inlineHTML(doc, sheet)
	if err != nil {
		t.Fatalf("inlineHTML doc: %v", err)
	}
	if !strings.Contains(compiledDoc, `margin:0;color:#333333;font-weight:600;font-size:13px`) {
		t.Fatalf("expected merged specificity + inline <style> declarations:\n%s", compiledDoc)
	}
	if !strings.Contains(compiledDoc, `color:#444444 !important`) {
		t.Fatalf("expected !important rule to beat non-important inline style:\n%s", compiledDoc)
	}
	if !strings.Contains(compiledDoc, `class="extra"`) {
		t.Fatalf("expected inline <style> @media class to be retained:\n%s", compiledDoc)
	}

	// Standalone <tr> partial must preserve <tr>/<td> without being stripped by HTML5 <div> fragment context.
	rowFrag := `{{ define "partials/row.tmpl" }}<tr><td class="cell">{{ .Val }}</td></tr>{{ end }}`
	compiledRow, err := inlineHTML(rowFrag, sheet)
	if err != nil {
		t.Fatalf("inlineHTML row fragment: %v", err)
	}
	if !strings.Contains(compiledRow, `<tr><td style="padding:4px 8px">{{ .Val }}</td></tr>`) {
		t.Fatalf("table row fragment corrupted:\n%s", compiledRow)
	}
}

func writeTestFile(t *testing.T, filePath, content string) {
	t.Helper()
	if err := os.WriteFile(filePath, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", filePath, err)
	}
}
