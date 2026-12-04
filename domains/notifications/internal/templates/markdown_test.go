package templates

import (
	"strings"
	"testing"
)

func TestRenderSafeMarkdownSafeAndUnsafeLinks(t *testing.T) {
	t.Parallel()

	t.Run("safe_schemes_render_anchors_with_noopener_noreferrer", func(t *testing.T) {
		t.Parallel()

		md := "Visit [HTTP](http://example.com/docs), [HTTPS](https://status.example.com/v2?ok=1), or [Email](mailto:help@example.com)."
		out, err := RenderSafeMarkdown(md)
		if err != nil {
			t.Fatalf("RenderSafeMarkdown failed: %v", err)
		}
		got := string(out)
		for _, want := range []string{
			`<a href="http://example.com/docs" rel="noopener noreferrer"`,
			`<a href="https://status.example.com/v2?ok=1" rel="noopener noreferrer"`,
			`<a href="mailto:help@example.com" rel="noopener noreferrer"`,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("expected %q in rendered markdown:\n%s", want, got)
			}
		}
		if strings.Contains(got, `href="#"`) {
			t.Errorf("unexpected dead href=\"#\" in output:\n%s", got)
		}
	})

	t.Run("unsafe_and_relative_links_degrade_to_span_without_dead_href", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name  string
			md    string
			label string
		}{
			{name: "javascript", md: "[Click JS](javascript:alert(1))", label: "Click JS"},
			{name: "data_uri", md: "[Click Data](data:text/html,<script>alert(1)</script>)", label: "Click Data"},
			{name: "relative_path", md: "[Relative](/settings/security)", label: "Relative"},
			{name: "protocol_relative", md: "[ProtoRel](//evil.example.com/phish)", label: "ProtoRel"},
			{name: "empty_href", md: "[Empty]()", label: "Empty"},
			{name: "ftp_scheme", md: "[FTP](ftp://files.example.com/a)", label: "FTP"},
			{name: "userinfo_url", md: "[Userinfo](https://user:pass@example.com/login)", label: "Userinfo"},
		}
		for _, tc := range cases {
			out, err := RenderSafeMarkdown(tc.md)
			if err != nil {
				t.Fatalf("RenderSafeMarkdown(%s) failed: %v", tc.name, err)
			}
			got := string(out)
			wantSpan := "<span>" + tc.label + "</span>"
			if !strings.Contains(got, wantSpan) {
				t.Errorf("[%s] expected %q in output, got:\n%s", tc.name, wantSpan, got)
			}
			if strings.Contains(got, "<a ") || strings.Contains(got, "</a>") || strings.Contains(got, `href="#"`) {
				t.Errorf("[%s] unsafe link must not render <a> or href=\"#\", got:\n%s", tc.name, got)
			}
		}
	})
}
