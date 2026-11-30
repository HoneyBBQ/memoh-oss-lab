//go:build !devseed

package bootstrap_test

import (
	"testing"

	"github.com/felinics/memoh/v2/internal/bootstrap"
)

func verifyDevSeedIdempotency(_ *testing.T, _ *bootstrap.Assembly) {
	// Exercised when built with -tags devseed (see seed_hook_dev_test.go).
}
