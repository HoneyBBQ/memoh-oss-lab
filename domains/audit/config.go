// Package audit implements the append-only security and compliance audit domain.
package audit

import "errors"

// Config defines startup-validated settings for the audit domain.
type Config struct {
	DefaultPageSize int32 `json:"default_page_size"`
	MaxPageSize     int32 `json:"max_page_size"`
}

// DefaultConfig returns production-safe pagination defaults for audit queries.
func DefaultConfig() Config {
	return Config{
		DefaultPageSize: 50,
		MaxPageSize:     100,
	}
}

// Validate enforces audit configuration bounds at startup.
func (c Config) Validate() error {
	if c.DefaultPageSize <= 0 {
		return errors.New("audit: default_page_size must be positive")
	}
	if c.MaxPageSize < c.DefaultPageSize || c.MaxPageSize > 500 {
		return errors.New("audit: max_page_size must be between default_page_size and 500")
	}
	return nil
}
