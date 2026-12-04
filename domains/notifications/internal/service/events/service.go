// Package events implements transactional domain event subscribers owned by the notifications domain.
package events

import (
	"context"
	"time"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

const defaultSecurityAlertTTL = 24 * time.Hour

// EmailSender is the narrow email service interface required by notifications event handlers.
type EmailSender interface {
	EnqueueCriticalInGlobalTx(ctx context.Context, tx db.GlobalTx, msg public.CriticalMessage) error
	EnqueueDefaultInGlobalTx(ctx context.Context, tx db.GlobalTx, msg public.DefaultEmailMessage) error
	ClearUnsubscribeSuppressionTx(ctx context.Context, exec db.GlobalExec, rawEmail string) error
}

// InboxCreator is the narrow inbox service interface required by notifications event handlers.
type InboxCreator interface {
	CreateTemplatedInboxItemInTx(ctx context.Context, tx db.GlobalTx, in public.CreateTemplatedInboxItemInput) (public.InboxItem, error)
}

// Options configures event handler delivery TTLs.
type Options struct {
	SecurityAlertTTL time.Duration
}

// Dependencies holds the narrow ports and sibling service interfaces required by notifications event subscribers.
type Dependencies struct {
	GlobalTx      db.GlobalTransactor
	Store         ports.EventsStore
	Email         EmailSender
	Inbox         InboxCreator
	Users         iampub.DirectoryReader
	Waitlist      iampub.WaitlistReader
	LocaleMatcher *i18n.Matcher
	Now           func() time.Time
}

// Service handles cross-domain CloudEvents delivered to notifications's event subscribers.
type Service struct {
	opts          Options
	globalTx      db.GlobalTransactor
	store         ports.EventsStore
	email         EmailSender
	inbox         InboxCreator
	users         iampub.DirectoryReader
	waitlist      iampub.WaitlistReader
	localeMatcher *i18n.Matcher
	now           func() time.Time
}

// New constructs an events Service with deterministic defaults.
func New(opts Options, deps Dependencies) *Service {
	if opts.SecurityAlertTTL <= 0 {
		opts.SecurityAlertTTL = defaultSecurityAlertTTL
	}
	matcher := deps.LocaleMatcher
	if matcher == nil {
		matcher = i18n.DefaultMatcher()
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		opts:          opts,
		globalTx:      deps.GlobalTx,
		store:         deps.Store,
		email:         deps.Email,
		inbox:         deps.Inbox,
		users:         deps.Users,
		waitlist:      deps.Waitlist,
		localeMatcher: matcher,
		now:           nowFn,
	}
}
