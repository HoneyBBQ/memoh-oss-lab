// Package redis provides a thin, instrumented Redis/Valkey UniversalClient factory with key-prefix helpers.
package redis

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/extra/redisotel/v9"
	goredis "github.com/redis/go-redis/v9"

	"github.com/felinics/memoh/v2/kernel/config"
)

// Config configures Redis/Valkey single-node, Sentinel failover, or Cluster connectivity.
type Config struct {
	Addrs           []string      `json:"addrs"`
	MasterName      string        `json:"master_name,omitzero"`
	Username        string        `json:"username,omitzero"`
	Password        config.Secret `json:"password,omitzero"`
	DB              int           `json:"db,omitzero"`
	KeyPrefix       string        `json:"key_prefix"`
	TLSEnabled      bool          `json:"tls_enabled,omitzero"`
	TLSServerName   string        `json:"tls_server_name,omitzero"`
	PoolSize        int           `json:"pool_size"`
	MinIdleConns    int           `json:"min_idle_conns"`
	PoolTimeout     time.Duration `json:"pool_timeout"`
	ConnMaxIdleTime time.Duration `json:"conn_max_idle_time"`
	ConnMaxLifetime time.Duration `json:"conn_max_lifetime"`
	DialTimeout     time.Duration `json:"dial_timeout"`
	ReadTimeout     time.Duration `json:"read_timeout"`
	WriteTimeout    time.Duration `json:"write_timeout"`
	MaxRetries      int           `json:"max_retries"`
}

// DefaultConfig returns production-safe Redis/Valkey connection and pool defaults.
func DefaultConfig() Config {
	return Config{
		Addrs:           []string{"127.0.0.1:6379"},
		PoolSize:        32,
		MinIdleConns:    4,
		PoolTimeout:     3 * time.Second,
		ConnMaxIdleTime: 5 * time.Minute,
		ConnMaxLifetime: 30 * time.Minute,
		DialTimeout:     3 * time.Second,
		ReadTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
		MaxRetries:      2,
	}
}

// Validate enforces Redis topology, pool, TLS, and timeout invariants.
func (c Config) Validate() error {
	var errs []error
	if len(c.Addrs) == 0 {
		errs = append(errs, errors.New("redis: addrs must contain at least one address"))
	}
	for _, addr := range c.Addrs {
		if strings.TrimSpace(addr) == "" {
			errs = append(errs, errors.New("redis: addrs must not contain empty address"))
			break
		}
	}
	if c.DB < 0 {
		errs = append(errs, errors.New("redis: db must be >= 0"))
	}
	if len(c.Addrs) > 1 && strings.TrimSpace(c.MasterName) == "" && c.DB != 0 {
		errs = append(errs, errors.New("redis: db must be 0 when running in cluster mode"))
	}
	if !c.TLSEnabled && strings.TrimSpace(c.TLSServerName) != "" {
		errs = append(errs, errors.New("redis: tls_server_name requires tls_enabled=true"))
	}
	if c.PoolSize < 1 {
		errs = append(errs, errors.New("redis: pool_size must be >= 1"))
	}
	if c.MinIdleConns < 0 || c.MinIdleConns > c.PoolSize {
		errs = append(errs, errors.New("redis: min_idle_conns must be between 0 and pool_size"))
	}
	if c.PoolTimeout <= 0 {
		errs = append(errs, errors.New("redis: pool_timeout must be positive"))
	}
	if c.ConnMaxIdleTime <= 0 {
		errs = append(errs, errors.New("redis: conn_max_idle_time must be positive"))
	}
	if c.ConnMaxLifetime <= 0 {
		errs = append(errs, errors.New("redis: conn_max_lifetime must be positive"))
	}
	if c.DialTimeout <= 0 {
		errs = append(errs, errors.New("redis: dial_timeout must be positive"))
	}
	if c.ReadTimeout <= 0 {
		errs = append(errs, errors.New("redis: read_timeout must be positive"))
	}
	if c.WriteTimeout <= 0 {
		errs = append(errs, errors.New("redis: write_timeout must be positive"))
	}
	if c.MaxRetries < 0 {
		errs = append(errs, errors.New("redis: max_retries must be >= 0"))
	}
	return errors.Join(errs...)
}

// Client wraps goredis.UniversalClient with explicit namespace prefixing, OTel hooks, and readiness checks.
type Client struct {
	raw         goredis.UniversalClient
	prefix      string
	metricsOnce sync.Once
	metricsDone chan struct{}
}

// Open initializes a single-node, Sentinel, or Cluster Redis UniversalClient with all Config fields
// and OpenTelemetry tracing/metrics wired (raw DB statements disabled to prevent token/OTP leakage).
func Open(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var tlsCfg *tls.Config
	if cfg.TLSEnabled {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: cfg.TLSServerName,
		}
	}

	rc := goredis.NewUniversalClient(&goredis.UniversalOptions{
		Addrs:           slices.Clone(cfg.Addrs),
		MasterName:      cfg.MasterName,
		Username:        cfg.Username,
		Password:        cfg.Password.ExposeSecret(),
		DB:              cfg.DB,
		TLSConfig:       tlsCfg,
		PoolSize:        cfg.PoolSize,
		MinIdleConns:    cfg.MinIdleConns,
		PoolTimeout:     cfg.PoolTimeout,
		ConnMaxIdleTime: cfg.ConnMaxIdleTime,
		ConnMaxLifetime: cfg.ConnMaxLifetime,
		DialTimeout:     cfg.DialTimeout,
		ReadTimeout:     cfg.ReadTimeout,
		WriteTimeout:    cfg.WriteTimeout,
		MaxRetries:      cfg.MaxRetries,
	})

	if err := redisotel.InstrumentTracing(rc, redisotel.WithDBStatement(false)); err != nil {
		_ = rc.Close()
		return nil, fmt.Errorf("redis: instrument tracing: %w", err)
	}
	metricsDone := make(chan struct{})
	if err := redisotel.InstrumentMetrics(rc, redisotel.WithCloseChan(metricsDone)); err != nil {
		close(metricsDone)
		_ = rc.Close()
		return nil, fmt.Errorf("redis: instrument metrics: %w", err)
	}

	return &Client{
		raw:         rc,
		prefix:      cfg.KeyPrefix,
		metricsDone: metricsDone,
	}, nil
}

// Raw returns the underlying goredis.UniversalClient for domain-specific pipelines, streams, and pub/sub.
func (c *Client) Raw() goredis.UniversalClient {
	return c.raw
}

// Key prefixes k with the configured deployment namespace.
func (c *Client) Key(k string) string {
	return c.prefix + k
}

// Ping verifies Redis connectivity for /readyz checks.
func (c *Client) Ping(ctx context.Context) error {
	return c.raw.Ping(ctx).Err()
}

// Close closes the underlying Redis connection pool and unregisters OTel metric callbacks.
func (c *Client) Close() error {
	if c == nil || c.raw == nil {
		return nil
	}
	if c.metricsDone != nil {
		c.metricsOnce.Do(func() { close(c.metricsDone) })
	}
	return c.raw.Close()
}
