// Package templates embeds precompiled locale-agnostic HTML/text email templates and 4-locale JSON i18n
// catalogs, and provides safe CommonMark rendering, CRLF header sanitization, and display-name URL defanging.
package templates

import (
	"bytes"
	"html/template"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	markdownParagraphStyle = "margin:0 0 12px 0;font-size:15px;line-height:1.65;color:#52525b;letter-spacing:-0.16px;"
	markdownListStyle      = "margin:0 0 12px 20px;padding:0;font-size:15px;line-height:1.65;color:#52525b;letter-spacing:-0.16px;"
	markdownListItemStyle  = "margin:0 0 6px 0;"
	markdownCodeStyle      = "padding:2px 5px;background-color:#f4f4f5;border-radius:4px;font-family:'SF Mono','Roboto Mono',Menlo,Consolas,monospace;font-size:13px;color:#18181b;"
	markdownStrongStyle    = "font-weight:600;color:#18181b;"
	markdownLinkStyle      = "color:#18181b;text-decoration:underline;"
)

var (
	// Default goldmark instance disables raw HTML blocks and inline HTML tags by default.
	safeMarkdown = goldmark.New()

	reSchemePrefix = regexp.MustCompile(`(?i)\bhttps?://|\bwww\.`)
	reDomainDot    = regexp.MustCompile(`([A-Za-z0-9-])\.([A-Za-z]{2,24}\b)`)
)

// SanitizeHeader strips CR, LF, NUL, and ASCII control characters to prevent SMTP/MIME header injection.
func SanitizeHeader(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == 0 || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// DefangDisplayText neutralizes URL schemes and domain-like dots inside user-controlled display names
// (such as TeamName or InviterName) so attackers cannot turn official emails into clickable phishing lures.
func DefangDisplayText(raw string) string {
	cleaned := SanitizeHeader(raw)
	cleaned = reSchemePrefix.ReplaceAllString(cleaned, "")
	for reDomainDot.MatchString(cleaned) {
		cleaned = reDomainDot.ReplaceAllString(cleaned, "$1[.]$2")
	}
	return strings.TrimSpace(cleaned)
}

// RenderSafeMarkdown converts CommonMark input into email-safe inline-CSS HTML using goldmark
// with raw HTML strictly disabled, safe links constrained to http/https/mailto with rel="noopener noreferrer",
// and unsafe link targets degraded cleanly to <span>...</span>.
func RenderSafeMarkdown(md string) (template.HTML, error) {
	var rawBuf bytes.Buffer
	if err := safeMarkdown.Convert([]byte(md), &rawBuf); err != nil {
		return "", err
	}

	ctxNode := &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := html.ParseFragment(bytes.NewReader(rawBuf.Bytes()), ctxNode)
	if err != nil {
		return "", err
	}

	var out bytes.Buffer
	for _, n := range nodes {
		sanitizeMarkdownNode(n)
		if err := html.Render(&out, n); err != nil {
			return "", err
		}
	}

	// Safe: goldmark omits raw HTML by default and escapes text nodes; unsafe anchors are degraded to <span>.
	return template.HTML(out.String()), nil //nolint:gosec // Rendered via goldmark and DOM-sanitized above.
}

func sanitizeMarkdownNode(n *html.Node) {
	if n.Type == html.ElementNode {
		switch strings.ToLower(n.Data) {
		case "a":
			sanitizeMarkdownAnchor(n)
		case "p":
			setInlineStyleAttr(n, markdownParagraphStyle)
		case "ul", "ol":
			setInlineStyleAttr(n, markdownListStyle)
		case "li":
			setInlineStyleAttr(n, markdownListItemStyle)
		case "code":
			setInlineStyleAttr(n, markdownCodeStyle)
		case "strong":
			setInlineStyleAttr(n, markdownStrongStyle)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		sanitizeMarkdownNode(c)
	}
}

func sanitizeMarkdownAnchor(n *html.Node) {
	href := ""
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, "href") {
			href = strings.TrimSpace(attr.Val)
			break
		}
	}
	if !isSafeEmailHref(href) {
		n.Data = "span"
		n.DataAtom = atom.Span
		n.Attr = nil
		return
	}
	n.Attr = []html.Attribute{
		{Key: "href", Val: href},
		{Key: "rel", Val: "noopener noreferrer"},
		{Key: "style", Val: markdownLinkStyle},
	}
}

func setInlineStyleAttr(n *html.Node, style string) {
	n.Attr = []html.Attribute{{Key: "style", Val: style}}
}

func isSafeEmailHref(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t\x00") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u.Host != "" && u.User == nil
	case "mailto":
		addr := strings.TrimSpace(u.Opaque)
		return addr != "" && strings.Contains(addr, "@") && !strings.ContainsAny(addr, " <>\"'")
	default:
		return false
	}
}
