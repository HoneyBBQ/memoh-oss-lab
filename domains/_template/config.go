// Package template provides the Golden Path reference domain module for Memoh Cloud 2.0.
package template

import "errors"

// Config defines startup-validated configuration for the template domain.
type Config struct {
	MaxItemsPerTeam int `json:"max_items_per_team"`
}

// DefaultConfig returns safe defaults for local development and tests.
func DefaultConfig() Config {
	return Config{
		MaxItemsPerTeam: 100,
	}
}

// Validate enforces domain configuration invariants at startup.
func (c Config) Validate() error {
	if c.MaxItemsPerTeam <= 0 {
		return errors.New("template: max_items_per_team must be positive")
	}
	return nil
}
