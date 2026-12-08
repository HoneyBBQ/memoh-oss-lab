// Package notifications implements the OSS personal in-app inbox and 4NF per-channel
// notification preference engine.
package notifications

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const defaultAppName = "Memoh"

// Config configures the OSS personal inbox and 4NF preference module.
type Config struct {
	DefaultPageSize      int32  `json:"default_page_size" doc:"Default page size for paginated personal inbox queries"`
	MaxPageSize          int32  `json:"max_page_size" doc:"Maximum page size for paginated personal inbox queries"`
	AppName              string `json:"app_name" doc:"Display application name injected into personal inbox templates"`
	TemplatesOverrideDir string `json:"templates_override_dir,omitzero" doc:"Optional directory overriding embedded plain-text inbox templates (<template_id>.{title,body}.tmpl or <locale>/<template_id>.{title,body}.tmpl)"`
	LocaleOverrideDir    string `json:"locale_override_dir,omitzero" doc:"Optional directory overlaying or extending i18n JSON locale catalogs (<bcp47>.json)"`
}

// DefaultConfig returns fail-safe defaults for OSS personal inbox and preference handling.
func DefaultConfig() Config {
	return Config{
		DefaultPageSize: pagination.DefaultLimit,
		MaxPageSize:     pagination.MaxLimit,
		AppName:         defaultAppName,
	}
}

// Validate enforces pagination bounds, display app name hygiene, and optional template/locale override directories.
func (c Config) Validate() error {
	var errs []error
	if c.DefaultPageSize < 1 {
		errs = append(errs, errors.New("notifications: default_page_size must be >= 1"))
	}
	if c.MaxPageSize < c.DefaultPageSize {
		errs = append(errs, errors.New("notifications: max_page_size must be >= default_page_size"))
	}
	if strings.TrimSpace(c.AppName) == "" || strings.ContainsAny(c.AppName, "\r\n") {
		errs = append(errs, errors.New("notifications: app_name is required and must not contain CRLF"))
	}
	if err := validateLocaleOverrideDir(c.LocaleOverrideDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateTemplatesOverrideDir(c); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validateLocaleOverrideDir(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return fmt.Errorf("notifications: locale_override_dir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("notifications: locale_override_dir must be a directory")
	}
	if _, err := i18n.LoadOverrideDir(trimmed); err != nil {
		return fmt.Errorf("notifications: validate locale_override_dir: %w", err)
	}
	return nil
}

func validateTemplatesOverrideDir(c Config) error {
	trimmed := strings.TrimSpace(c.TemplatesOverrideDir)
	if trimmed == "" {
		return nil
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return fmt.Errorf("notifications: templates_override_dir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("notifications: templates_override_dir must be a directory")
	}
	if _, err := templates.NewEngine(templates.Options{
		OverrideDir:       trimmed,
		LocaleOverrideDir: c.LocaleOverrideDir,
		AppName:           c.AppName,
	}); err != nil {
		return fmt.Errorf("notifications: validate templates_override_dir: %w", err)
	}
	return nil
}
