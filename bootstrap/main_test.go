package bootstrap_test

import (
	"os"
	"testing"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/bootstrap/iamtest"
)

func TestMain(m *testing.M) {
	os.Exit(iamtest.RunWithSharedInfra(m, bootstrap.RunMigrations))
}
