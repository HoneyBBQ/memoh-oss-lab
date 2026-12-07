package store

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"sync"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/redis"
)

const (
	negativeCacheSentinel  = "missing"
	pendingOAuthLinkPrefix = "iam:mfa:pending_oauth:v1:"
	maxInMemoryPending     = 4096
)

var (
	_ public.NegativeCache        = (*RedisNegativeCache)(nil)
	_ ports.PendingOAuthLinkStore = (*PendingOAuthLinkStore)(nil)
)

// RedisNegativeCache implements public.NegativeCache on top of kernel/redis.
type RedisNegativeCache struct {
	client *redis.Client
}

type pendingLinkEntry struct {
	link      ports.PendingOAuthLink
	expiresAt time.Time
}

// PendingOAuthLinkStore stores deferred OAuth auto-links across MFA challenges in Redis,
// falling back to a bounded in-process map when Redis is not configured (tests/single-node dev).
type PendingOAuthLinkStore struct {
	client *redis.Client
	nowFn  func() time.Time

	mu    sync.Mutex
	items map[string]pendingLinkEntry
}

// NewRedisNegativeCache constructs a negative cache backed by client (no-op when client is nil).
func NewRedisNegativeCache(client *redis.Client) *RedisNegativeCache {
	return &RedisNegativeCache{client: client}
}

// IsMissing reports whether key was recently cached as missing.
func (c *RedisNegativeCache) IsMissing(ctx context.Context, key string) bool {
	if c == nil || c.client == nil || c.client.Raw() == nil {
		return false
	}
	data, err := c.client.Raw().Get(ctx, c.client.Key(key)).Bytes()
	return err == nil && string(data) == negativeCacheSentinel
}

// MarkMissing records a short-lived missing-token sentinel without overwriting existing keys.
func (c *RedisNegativeCache) MarkMissing(ctx context.Context, key string, ttl time.Duration) {
	if c == nil || c.client == nil || c.client.Raw() == nil {
		return
	}
	if err := c.client.Raw().SetNX(ctx, c.client.Key(key), negativeCacheSentinel, ttl).Err(); err != nil {
		if logger := c.client.Logger(); logger != nil {
			logger.DebugContext(ctx, "iam_negative_cache_mark_missing_failed", slog.String("error", err.Error()))
		}
	}
}

// NewPendingOAuthLinkStore creates a PendingOAuthLinkStore backed by client when non-nil.
func NewPendingOAuthLinkStore(client *redis.Client, nowFn func() time.Time) *PendingOAuthLinkStore {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &PendingOAuthLinkStore{
		client: client,
		nowFn:  nowFn,
		items:  make(map[string]pendingLinkEntry),
	}
}

func pendingOAuthKey(ticketDigest []byte) string {
	return pendingOAuthLinkPrefix + hex.EncodeToString(ticketDigest)
}

// Save stores a deferred OAuth link keyed by the SHA-256 digest of the MFA ticket.
func (s *PendingOAuthLinkStore) Save(ctx context.Context, ticketDigest []byte, link ports.PendingOAuthLink, ttl time.Duration) error {
	if len(ticketDigest) == 0 || ttl <= 0 {
		return nil
	}
	key := pendingOAuthKey(ticketDigest)
	if s.client != nil && s.client.Raw() != nil {
		rawBytes, err := json.Marshal(link)
		if err != nil {
			return err
		}
		return s.client.Raw().Set(ctx, s.client.Key(key), rawBytes, ttl).Err()
	}
	now := s.nowFn().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items == nil {
		s.items = make(map[string]pendingLinkEntry)
	}
	for k, v := range s.items {
		if !v.expiresAt.After(now) {
			delete(s.items, k)
		}
	}
	if len(s.items) >= maxInMemoryPending {
		// Evict oldest expired/arbitrary entry to stay bounded.
		for k := range s.items {
			delete(s.items, k)
			break
		}
	}
	s.items[key] = pendingLinkEntry{link: link, expiresAt: now.Add(ttl)}
	return nil
}

// Load retrieves a pending OAuth link for ticketDigest without holding any DB lock.
func (s *PendingOAuthLinkStore) Load(ctx context.Context, ticketDigest []byte) (ports.PendingOAuthLink, bool, error) {
	if len(ticketDigest) == 0 {
		return ports.PendingOAuthLink{}, false, nil
	}
	key := pendingOAuthKey(ticketDigest)
	if s.client != nil && s.client.Raw() != nil {
		rawBytes, err := s.client.Raw().Get(ctx, s.client.Key(key)).Bytes()
		if err != nil {
			if errors.Is(err, goredis.Nil) {
				return ports.PendingOAuthLink{}, false, nil
			}
			return ports.PendingOAuthLink{}, false, err
		}
		var link ports.PendingOAuthLink
		if unmarshalErr := json.Unmarshal(rawBytes, &link); unmarshalErr != nil {
			return ports.PendingOAuthLink{}, false, unmarshalErr
		}
		return link, true, nil
	}
	now := s.nowFn().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.items[key]
	if !ok {
		return ports.PendingOAuthLink{}, false, nil
	}
	if !entry.expiresAt.After(now) {
		delete(s.items, key)
		return ports.PendingOAuthLink{}, false, nil
	}
	return entry.link, true, nil
}

// Delete removes a consumed or obsolete pending OAuth link entry.
func (s *PendingOAuthLinkStore) Delete(ctx context.Context, ticketDigest []byte) {
	if len(ticketDigest) == 0 {
		return
	}
	key := pendingOAuthKey(ticketDigest)
	if s.client != nil && s.client.Raw() != nil {
		if err := s.client.Raw().Del(ctx, s.client.Key(key)).Err(); err != nil {
			if logger := s.client.Logger(); logger != nil {
				logger.DebugContext(ctx, "iam_pending_oauth_link_delete_failed", slog.String("error", err.Error()))
			}
		}
		return
	}
	s.mu.Lock()
	delete(s.items, key)
	s.mu.Unlock()
}
