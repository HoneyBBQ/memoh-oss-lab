// Package iam implements identity, team isolation, and role-based membership management.
package iam

import (
	"errors"
	"strings"
)

// Config defines startup-validated settings for the IAM domain (maps to the "iam:" YAML section).
type Config struct {
	SessionCookieName   string `json:"session_cookie_name"`
	SessionTTLHours     int    `json:"session_ttl_hours"`
	MaxFreeTeamsPerUser int    `json:"max_free_teams_per_user"`
}

// DefaultConfig returns OWASP-hardened session and team quota defaults.
func DefaultConfig() Config {
	return Config{
		SessionCookieName:   "__Host-memoh_sid",
		SessionTTLHours:     168,
		MaxFreeTeamsPerUser: 1,
	}
}

// Validate enforces IAM configuration invariants at startup.
func (c Config) Validate() error {
	if strings.TrimSpace(c.SessionCookieName) == "" {
		return errors.New("iam: session_cookie_name is required")
	}
	if c.SessionTTLHours <= 0 {
		return errors.New("iam: session_ttl_hours must be positive")
	}
	if c.MaxFreeTeamsPerUser <= 0 {
		return errors.New("iam: max_free_teams_per_user must be positive")
	}
	return nil
}
