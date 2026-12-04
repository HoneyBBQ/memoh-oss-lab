package redistest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/felinics/memoh/v2/kernel/redis/redistest"
)

func TestStartRedisProvidesIsolatedPrefixesOnOneContainer(t *testing.T) {
	t.Parallel()
	redistest.RequireRedis(t)

	tr, err := redistest.StartRedis(t.Context())
	if err != nil {
		t.Fatalf("StartRedis: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := tr.Close(context.WithoutCancel(t.Context())); closeErr != nil {
			t.Errorf("tr.Close: %v", closeErr)
		}
	})

	clientA := tr.NewClient(t)
	clientB := tr.NewClient(t)

	if setErr := clientA.Raw().Set(t.Context(), clientA.Key("shared_key"), "value_a", time.Minute).Err(); setErr != nil {
		t.Fatalf("clientA Set: %v", setErr)
	}
	valA, err := clientA.Raw().Get(t.Context(), clientA.Key("shared_key")).Result()
	if err != nil || valA != "value_a" {
		t.Fatalf("clientA Get = (%q, %v), want (value_a, nil)", valA, err)
	}
	_, errB := clientB.Raw().Get(t.Context(), clientB.Key("shared_key")).Result()
	if !errors.Is(errB, goredis.Nil) {
		t.Fatalf("clientB Get err = %v, want redis.Nil (full KeyPrefix isolation)", errB)
	}
}
