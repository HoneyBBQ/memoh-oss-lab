package iam_test

import (
	"context"
	"errors"
	"testing"

	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
)

func TestCreateTeamDefaultAndGuard(t *testing.T) {
	t.Parallel()

	mod := iam.New(iamspi.Extension{})
	id, err := mod.CreateTeam(context.Background(), "usr_1", "  Alpha ")
	if err != nil || id != "team-alpha" {
		t.Fatalf("got (%q, %v), want (team-alpha, nil)", id, err)
	}

	wantErr := errors.New("quota exceeded")
	guarded := iam.New(iamspi.Extension{
		CreateTeamGuards: []iamspi.CreateTeamGuard{
			func(context.Context, iampub.UserID) error { return wantErr },
		},
	})
	if _, err := guarded.CreateTeam(context.Background(), "usr_1", "beta"); !errors.Is(err, wantErr) {
		t.Fatalf("got err %v, want %v", err, wantErr)
	}
}
