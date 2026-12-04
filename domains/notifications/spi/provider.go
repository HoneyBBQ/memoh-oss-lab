// Package spi defines neutral service-provider extension interfaces for the notifications domain.
// Composition roots and external editions plug custom email delivery drivers, open-set templates,
// notification categories, and durable staff auditors into notifications through this package.
package spi

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

var (
	// ErrInvalidEmailProvider indicates an email provider driver name or factory is empty or nil.
	ErrInvalidEmailProvider = errors.New("notifications spi: invalid email provider")
	// ErrDuplicateEmailProvider indicates an email provider driver name is already registered.
	ErrDuplicateEmailProvider = errors.New("notifications spi: email provider already registered")
	// ErrUnknownEmailProvider indicates no email provider factory is registered for the requested driver.
	ErrUnknownEmailProvider = errors.New("notifications spi: unknown email provider")
)

// OutboundEmail is a rendered multipart/alternative message ready for stateless provider transmission.
type OutboundEmail struct {
	// From is the RFC 5322 sender address for the outbound stream.
	From string
	// To is the recipient email address.
	To string
	// Subject is the rendered email subject line.
	Subject string
	// TextBody is the plain-text message body.
	TextBody string
	// HTMLBody is the HTML message body.
	HTMLBody string
	// IdempotencyKey deduplicates upstream transmission retries when supported by the driver.
	IdempotencyKey string
	// UnsubscribeURL optionally supplies the RFC 8058 List-Unsubscribe target URL.
	UnsubscribeURL string
}

// EmailProvider delivers rendered email without applying notification policy.
type EmailProvider interface {
	// Send transmits email via the backing transport and returns the provider-assigned message identifier.
	Send(ctx context.Context, email OutboundEmail) (providerMsgID string, err error)
}

// EmailProviderFactory constructs an EmailProvider instance from driver-specific raw configuration.
type EmailProviderFactory func(ctx context.Context, rawConfig map[string]any) (EmailProvider, error)

// EmailProviderRegistry is an open-set, concurrency-safe registry of EmailProvider driver factories.
type EmailProviderRegistry struct {
	mu        sync.RWMutex
	factories map[string]EmailProviderFactory
}

// NewEmailProviderRegistry constructs an empty EmailProviderRegistry.
func NewEmailProviderRegistry() *EmailProviderRegistry {
	return &EmailProviderRegistry{factories: make(map[string]EmailProviderFactory)}
}

// Register binds factory to the normalized lowercase driver name.
func (r *EmailProviderRegistry) Register(driver string, factory EmailProviderFactory) error {
	key := normalizeDriverName(driver)
	if key == "" {
		return fmt.Errorf("%w: empty driver name", ErrInvalidEmailProvider)
	}
	if factory == nil {
		return fmt.Errorf("%w: nil factory for %q", ErrInvalidEmailProvider, key)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.factories[key]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateEmailProvider, key)
	}
	r.factories[key] = factory
	return nil
}

// MustRegister registers factory under driver and panics if registration fails.
func (r *EmailProviderRegistry) MustRegister(driver string, factory EmailProviderFactory) {
	if err := r.Register(driver, factory); err != nil {
		panic(err)
	}
}

// Build instantiates an EmailProvider using the factory registered under driver.
func (r *EmailProviderRegistry) Build(ctx context.Context, driver string, rawConfig map[string]any) (EmailProvider, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownEmailProvider, driver)
	}
	key := normalizeDriverName(driver)
	r.mu.RLock()
	factory, ok := r.factories[key]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownEmailProvider, driver)
	}
	return factory(ctx, rawConfig)
}

// Has reports whether driver is registered in r.
func (r *EmailProviderRegistry) Has(driver string) bool {
	if r == nil {
		return false
	}
	key := normalizeDriverName(driver)
	r.mu.RLock()
	_, ok := r.factories[key]
	r.mu.RUnlock()
	return ok
}

// Drivers returns the sorted list of registered driver names.
func (r *EmailProviderRegistry) Drivers() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]string, 0, len(r.factories))
	for name := range r.factories {
		out = append(out, name)
	}
	r.mu.RUnlock()
	slices.Sort(out)
	return out
}

func normalizeDriverName(driver string) string {
	return strings.ToLower(strings.TrimSpace(driver))
}
