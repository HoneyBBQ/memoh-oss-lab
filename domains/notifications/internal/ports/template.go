package ports

import (
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
)

// TemplateEngine renders localized email and personal inbox templates via the open TemplateRegistry SPI.
type TemplateEngine interface {
	NormalizeLocale(locale string) string
	DecodeEmailPayload(templateID string, rawJSON []byte) (any, error)
	RenderEmail(locale, templateID string, payload any, frontendBaseURL, unsubscribeURL string) (notifspi.RenderedTemplate, error)
	RenderInbox(locale string, payload public.InboxPayload) (resolvedLocale string, rendered notifspi.RenderedTemplate, err error)
}
