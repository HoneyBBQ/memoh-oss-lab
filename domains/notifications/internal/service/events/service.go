// Package events implements transactional CloudEvents subscribers owned by the OSS personal inbox domain.
package events

import (
	"context"
	"log/slog"
	"time"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

// InboxCreator is the narrow inbox service interface required by notifications event handlers.
type InboxCreator interface {
	CreateTemplatedInboxItemInTx(ctx context.Context, tx db.GlobalTx, in public.CreateTemplatedInboxItemInput) (public.CreateInboxItemResult, error)
}

// Dependencies holds the narrow ports required by OSS notifications event subscribers.
type Dependencies struct {
	GlobalTx      db.GlobalTransactor
	Store         ports.EventsStore
	Inbox         InboxCreator
	Users         iampub.DirectoryReader
	LocaleMatcher *i18n.Matcher
	Logger        *slog.Logger
	Now           func() time.Time
}

// Service handles cross-domain CloudEvents delivered to OSS personal inbox subscribers.
type Service struct {
	globalTx      db.GlobalTransactor
	store         ports.EventsStore
	inbox         InboxCreator
	users         iampub.DirectoryReader
	localeMatcher *i18n.Matcher
	logger        *slog.Logger
	now           func() time.Time
}

// New constructs an events Service with deterministic defaults.
func New(deps Dependencies) *Service {
	matcher := deps.LocaleMatcher
	if matcher == nil {
		matcher = i18n.DefaultMatcher()
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		globalTx:      deps.GlobalTx,
		store:         deps.Store,
		inbox:         deps.Inbox,
		users:         deps.Users,
		localeMatcher: matcher,
		logger:        logger,
		now:           nowFn,
	}
}
