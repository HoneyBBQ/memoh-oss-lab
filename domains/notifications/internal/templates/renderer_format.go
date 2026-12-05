package templates

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"maps"
	"strings"

	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
)

func validateRenderedEmail(locale, templateID string, out notifspi.RenderedTemplate) (notifspi.RenderedTemplate, error) {
	subject := SanitizeHeader(out.Subject)
	if subject == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty rendered subject (%s, %s)", locale, templateID)
	}
	if len(out.HTMLBody) >= MaxRenderedHTMLBytes {
		return notifspi.RenderedTemplate{}, fmt.Errorf(
			"templates: rendered HTML (%s, %s) size %d exceeds %d byte budget",
			locale, templateID, len(out.HTMLBody), MaxRenderedHTMLBytes,
		)
	}
	out.Subject = subject
	return out, nil
}

func validateRenderedInbox(locale, templateID string, out notifspi.RenderedTemplate) (notifspi.RenderedTemplate, error) {
	title := SanitizeHeader(out.Title)
	if title == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty inbox title (%s, %s)", locale, templateID)
	}
	body := strings.TrimSpace(out.TextBody)
	if body == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty inbox body (%s, %s)", locale, templateID)
	}
	out.Title = title
	out.TextBody = body
	return out, nil
}

func decodeMapJSON(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return map[string]any{}, nil
	}
	return m, nil
}

func extractMapEmailData(raw any, fallbackBaseURL string) (map[string]any, string, string, error) {
	baseURL := fallbackBaseURL
	unsubURL := ""
	payload := raw
	if in, ok := raw.(emailRenderInput); ok {
		payload = in.payload
		if in.frontendBaseURL != "" {
			baseURL = in.frontendBaseURL
		}
		unsubURL = in.unsubscribeURL
	}
	data, err := toTemplateMap(payload)
	if err != nil {
		return nil, "", "", err
	}
	return data, baseURL, unsubURL, nil
}

func toTemplateMap(raw any) (map[string]any, error) {
	if m, ok := raw.(map[string]any); ok {
		cloned := make(map[string]any, len(m))
		maps.Copy(cloned, m)
		return cloned, nil
	}
	buf, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("templates: encode payload %T: %w", raw, err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf, &m); err != nil {
		return nil, fmt.Errorf("templates: convert payload %T to map: %w", raw, err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func enrichPackEmailData(data map[string]any, baseURL, unsubURL string) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if _, hasActionURL := data["ActionURL"]; !hasActionURL {
		if actionPath, ok := data["ActionPath"].(string); ok {
			data["ActionURL"] = buildActionURL(base, actionPath)
		}
	}
	if _, hasUnsub := data[fieldUnsubscribeURL]; !hasUnsub {
		data[fieldUnsubscribeURL] = strings.TrimSpace(unsubURL)
	}
}

func buildActionURL(base, actionPath string) string {
	trimmed := strings.TrimSpace(actionPath)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.ContainsAny(trimmed, "\\\r\n") {
		return ""
	}
	if base == "" {
		return trimmed
	}
	return base + trimmed
}
