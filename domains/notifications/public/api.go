package public

import (
	"context"
	"regexp"
	"slices"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/jobs"
)

// Canonical stream isolation constants, River queues, preference channels, and domain enums.
const (
	// CriticalQueue is the River queue name for low-latency authentication and security notifications.
	CriticalQueue = "notifications_critical"
	// DefaultQueue is the River queue name for standard transactional and operational notifications.
	DefaultQueue = "notifications_default"

	// ChannelEmail is the preference channel key controlling outbound email delivery.
	ChannelEmail = "email"
	// ChannelInApp is the preference channel key controlling personal in-app inbox delivery.
	ChannelInApp = "in_app"

	// StreamCriticalAuth isolates OTP, magic-link, and break-glass authentication mail.
	StreamCriticalAuth Stream = "critical_auth"
	// StreamTransactional isolates mandatory transactional receipts, notices, and service lifecycle mail.
	StreamTransactional Stream = "transactional"
	// StreamOperationalDigest isolates team invitations and operational digest mail.
	StreamOperationalDigest Stream = "operational_digest"

	// CategorySecurity classifies mandatory account security notices.
	CategorySecurity Category = "SECURITY"
	// CategoryServiceMandatory classifies non-opt-outable service lifecycle notices.
	CategoryServiceMandatory Category = "SERVICE_MANDATORY"
	// CategoryAccount classifies account lifecycle and profile notifications.
	CategoryAccount Category = "ACCOUNT"
	// CategoryTeam classifies configurable team collaboration notifications.
	CategoryTeam Category = "TEAM"
	// CategorySystem classifies system-wide platform notices.
	CategorySystem Category = "SYSTEM"
	// CategoryOperational classifies configurable operational digest notifications.
	CategoryOperational Category = "OPERATIONAL"

	// SeverityInfo represents informational inbox items and banners.
	SeverityInfo Severity = "INFO"
	// SeverityWarning represents cautionary inbox items and banners.
	SeverityWarning Severity = "WARNING"
	// SeverityCritical represents urgent security or service-impacting notices.
	SeverityCritical Severity = "CRITICAL"

	// SuppressionHardBounce indicates permanent recipient suppression after a hard SMTP bounce.
	SuppressionHardBounce SuppressionReason = "HARD_BOUNCE"
	// SuppressionSpamComplaint indicates permanent recipient suppression after a spam complaint.
	SuppressionSpamComplaint SuppressionReason = "SPAM_COMPLAINT"
	// SuppressionUnsubscribe indicates user-initiated list unsubscribe suppression.
	SuppressionUnsubscribe SuppressionReason = "UNSUBSCRIBE"

	// DeliveryQueued indicates the delivery job was persisted and awaiting worker dispatch.
	DeliveryQueued DeliveryStatus = "QUEUED"
	// DeliverySent indicates the outbound mail provider accepted the message.
	DeliverySent DeliveryStatus = "SENT"
	// DeliveryDelivered indicates the provider reported successful recipient delivery.
	DeliveryDelivered DeliveryStatus = "DELIVERED"
	// DeliverySuppressed indicates dispatch was skipped due to suppression list match.
	DeliverySuppressed DeliveryStatus = "SUPPRESSED"
	// DeliveryBounced indicates the provider reported an SMTP bounce webhook event.
	DeliveryBounced DeliveryStatus = "BOUNCED"
	// DeliveryComplained indicates the provider reported a spam complaint webhook event.
	DeliveryComplained DeliveryStatus = "COMPLAINED"
	// DeliveryFailed indicates delivery failed with a non-retryable error or exhausted attempts.
	DeliveryFailed DeliveryStatus = "FAILED"
)

var (
	streamPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	categoryPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
)

// Stream isolates outbound email sender identities and reputation pools.
type Stream string

// Category classifies notification preference and inbox routing rules.
type Category string

// Severity classifies visual urgency for inbox items and site-wide announcements.
type Severity string

// SuppressionReason classifies why an email HMAC is suppressed in notif_suppressions.
type SuppressionReason string

// DeliveryStatus tracks the lifecycle of a masked row in notif_deliveries.
type DeliveryStatus string

// CriticalMessage is the transactional envelope enqueued onto notifications_critical.
type CriticalMessage struct {
	// DedupKey prevents duplicate sends for the same logical authentication action.
	DedupKey string
	// ToEmail is the recipient email address.
	ToEmail string
	// Locale is the preferred BCP-47 locale for template rendering.
	Locale string
	// ExpiresAt bounds how long a queued critical message remains deliverable.
	ExpiresAt time.Time
	// Payload holds the strongly-typed template payload registered in the template registry.
	Payload CriticalPayload
}

// CriticalDispatcher enqueues high-priority authentication or break-glass notifications
// onto notifications_critical without leaking database transactions across domains.
type CriticalDispatcher interface {
	// EnqueueCritical immediately persists and dispatches msg on the critical queue.
	EnqueueCritical(ctx context.Context, msg CriticalMessage) error
	// PrepareCritical prepares a River batch item so msg is enqueued inside caller transactions.
	PrepareCritical(ctx context.Context, msg CriticalMessage) (jobs.BatchItem, error)
}

// DefaultEmailMessage is the transactional envelope enqueued onto notifications_default.
type DefaultEmailMessage struct {
	// DedupKey prevents duplicate sends across retries.
	DedupKey string
	// RecipientUserID optionally associates delivery with user notification preferences.
	RecipientUserID *uuid.UUID
	// ScopeTeamID optionally associates delivery with team-scoped preferences.
	ScopeTeamID *uuid.UUID
	// ToEmail is the recipient email address.
	ToEmail string
	// Locale is the preferred BCP-47 locale for template rendering.
	Locale string
	// Category classifies preference and opt-out eligibility.
	Category Category
	// Mandatory bypasses user opt-out preferences and routes onto the transactional stream when true.
	Mandatory bool
	// CooldownKey optionally deduplicates noisy alerts over CooldownTTL.
	CooldownKey string
	// CooldownTTL bounds the cooldown suppression window for CooldownKey.
	CooldownTTL time.Duration
	// Payload holds the strongly-typed default queue template payload registered in the template registry.
	Payload DefaultPayload
}

// DefaultDispatcher enqueues standard transactional or operational notifications onto notifications_default.
type DefaultDispatcher interface {
	// EnqueueDefault immediately persists and dispatches msg on the default queue.
	EnqueueDefault(ctx context.Context, msg DefaultEmailMessage) error
	// PrepareDefault prepares a River batch item so msg is enqueued inside caller transactions.
	PrepareDefault(ctx context.Context, msg DefaultEmailMessage) (jobs.BatchItem, error)
}

// CreateInboxItemInput carries validated fields to create a personal in-app inbox item.
type CreateInboxItemInput struct {
	// RecipientUserID identifies the target user inbox.
	RecipientUserID uuid.UUID
	// ScopeTeamID optionally links the inbox item to a tenant team.
	ScopeTeamID *uuid.UUID
	// Category classifies the inbox item for filtering and preference enforcement.
	Category Category
	// Mandatory bypasses user in-app opt-out preferences when true.
	Mandatory bool
	// DedupKey optionally guarantees at-most-once inbox creation per recipient.
	DedupKey string
	// Severity indicates display urgency.
	Severity Severity
	// Locale records the rendered language of Title and Body.
	Locale string
	// Title is the rendered headline shown in the inbox list.
	Title string
	// Body is the rendered message body shown in the inbox detail view.
	Body string
	// ActionPath is an optional relative application path linked from the item.
	ActionPath string
}

// CreateTemplatedInboxInput aliases CreateTemplatedInboxItemInput for concise caller usage.
type CreateTemplatedInboxInput = CreateTemplatedInboxItemInput

// CreateTemplatedInboxItemInput carries strongly-typed payload fields rendered at write time for the target locale.
type CreateTemplatedInboxItemInput struct {
	// RecipientUserID identifies the target user inbox.
	RecipientUserID uuid.UUID
	// ScopeTeamID optionally links the inbox item to a tenant team.
	ScopeTeamID *uuid.UUID
	// Category classifies the inbox item.
	Category Category
	// Mandatory bypasses user in-app opt-out preferences when true.
	Mandatory bool
	// DedupKey optionally guarantees at-most-once inbox creation per recipient.
	DedupKey string
	// Severity indicates display urgency.
	Severity Severity
	// Locale selects the localized template strings used when rendering Payload.
	Locale string
	// ActionPath is an optional relative application path linked from the item.
	ActionPath string
	// Payload holds the strongly-typed template data rendered at write time.
	Payload InboxPayload
}

// InboxItem represents a personal notification row in notif_inbox_items.
type InboxItem struct {
	// ID is the typed identifier of the inbox item.
	ID InboxItemID
	// RecipientUserID identifies the owning recipient user.
	RecipientUserID uuid.UUID
	// ScopeTeamID optionally identifies the associated team.
	ScopeTeamID *uuid.UUID
	// Category classifies the inbox notification.
	Category Category
	// Severity indicates display urgency.
	Severity Severity
	// Locale records the BCP-47 locale of Title and Body.
	Locale string
	// Title is the rendered headline.
	Title string
	// Body is the rendered message text.
	Body string
	// ActionPath is an optional relative navigation path.
	ActionPath string
	// CreatedAt records when the item was created in UTC.
	CreatedAt time.Time
	// ReadAt records when the recipient marked the item as read, if ever.
	ReadAt *time.Time
}

// ListInboxItemsParams defines filter and keyset pagination options for personal inbox queries.
type ListInboxItemsParams struct {
	// RecipientUserID identifies whose inbox to list.
	RecipientUserID uuid.UUID
	// ScopeTeamID optionally filters items to one team.
	ScopeTeamID *uuid.UUID
	// IsRead optionally filters items by read state (false = unread, true = read) when non-nil.
	IsRead *bool
	// UnreadOnly restricts results to items with ReadAt == nil when true (legacy shorthand for IsRead=false).
	UnreadOnly bool
	// Categories optionally filters items to the specified categories.
	Categories []Category
	// Severities optionally filters items to the specified severity levels.
	Severities []Severity
	// Limit caps the maximum number of returned items.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
}

// InboxItemPage carries a keyset-paginated slice of personal inbox items.
type InboxItemPage struct {
	// Items holds the returned personal inbox items for this page.
	Items []InboxItem
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// InAppWriter writes personal in-app inbox items for upstream domain consumers.
type InAppWriter interface {
	// CreateInboxItem persists a pre-rendered personal inbox item.
	CreateInboxItem(ctx context.Context, in CreateInboxItemInput) (InboxItem, error)
	// CreateTemplatedInboxItem renders a localized template payload and persists the resulting inbox item.
	CreateTemplatedInboxItem(ctx context.Context, in CreateTemplatedInboxInput) (InboxItem, error)
}

// Preference represents a user's per-channel notification toggles for a configurable category.
type Preference struct {
	// UserID identifies the user owning the preference.
	UserID uuid.UUID
	// ScopeTeamID optionally scopes the preference to a team.
	ScopeTeamID *uuid.UUID
	// Category identifies the configurable notification category.
	Category Category
	// Channels maps delivery channel keys (such as ChannelEmail or ChannelInApp) to enabled booleans.
	Channels map[string]bool
	// UpdatedAt records the last preference update time in UTC.
	UpdatedAt time.Time
}

// PreferencePatch updates or resets a single category's per-channel delivery toggles.
type PreferencePatch struct {
	// Category identifies the configurable category to update or reset.
	Category Category
	// Channels maps canonical delivery channel keys (ChannelEmail, ChannelInApp) to desired enabled booleans.
	Channels map[string]bool
	// ResetToDefault removes any persisted preference override for (scope, Category) when true.
	ResetToDefault bool
}

// PreferenceCategoryMeta describes policy, supported channels, defaults, and inheritance for a registered category.
type PreferenceCategoryMeta struct {
	// Category is the canonical uppercase notification category identifier.
	Category Category
	// Mandatory reports whether recipients cannot opt out of this category.
	Mandatory bool
	// SupportedChannels lists the canonical delivery channel keys allowed for this category.
	SupportedChannels []string
	// Inherited reports whether the requested scope inherits values rather than storing an explicit scope override.
	Inherited bool
	// DefaultChannels maps each canonical channel key to the category's default enabled state.
	DefaultChannels map[string]bool
}

// PreferencesView pairs effective configurable preferences with metadata for every registered category.
type PreferencesView struct {
	// Items holds effective preferences for all non-mandatory configurable categories.
	Items []Preference
	// Categories holds metadata for all registered categories, including mandatory ones.
	Categories []PreferenceCategoryMeta
}

// LocalizedText holds localized title and body copy for a single canonical locale.
type LocalizedText struct {
	// Title is the localized banner headline.
	Title string `json:"title"`
	// Body is the localized banner body text.
	Body string `json:"body"`
}

// CreateAnnouncementInput carries validated staff fields to create a site-wide banner.
type CreateAnnouncementInput struct {
	// StaffActorID identifies the staff member creating the announcement.
	StaffActorID uuid.UUID
	// Severity indicates display urgency for the banner.
	Severity Severity
	// Locales maps canonical BCP-47 locale tags to translated banner copy.
	Locales map[string]LocalizedText
	// ActionPath is an optional relative destination path for the banner CTA.
	ActionPath string
	// StartsAt records when the banner becomes active in UTC.
	StartsAt time.Time
	// EndsAt records when the banner expires in UTC.
	EndsAt time.Time
	// AuditReason records the staff audit justification.
	AuditReason string
}

// UpdateAnnouncementInput carries validated staff fields to update an existing site-wide banner.
type UpdateAnnouncementInput struct {
	// ID identifies the existing announcement to update.
	ID AnnouncementID
	// Severity indicates display urgency for the banner.
	Severity Severity
	// Locales maps canonical BCP-47 locale tags to translated banner copy.
	Locales map[string]LocalizedText
	// ActionPath is an optional relative destination path for the banner CTA.
	ActionPath string
	// StartsAt records when the banner becomes active in UTC.
	StartsAt time.Time
	// EndsAt records when the banner expires in UTC.
	EndsAt time.Time
	// Enabled controls whether the banner is active during its schedule window.
	Enabled bool
	// Reason records the staff audit justification.
	Reason string
}

// Announcement represents a site-wide banner row in notif_announcements.
type Announcement struct {
	// ID is the typed identifier of the announcement.
	ID AnnouncementID
	// Severity indicates display urgency.
	Severity Severity
	// Title is the resolved localized headline for ResolvedLocale.
	Title string
	// Body is the resolved localized copy for ResolvedLocale.
	Body string
	// ResolvedLocale is the canonical locale selected for Title and Body.
	ResolvedLocale string
	// Locales maps all stored locale variants.
	Locales map[string]LocalizedText
	// ActionPath is the optional relative CTA path.
	ActionPath string
	// StartsAt records activation time in UTC.
	StartsAt time.Time
	// EndsAt records expiration time in UTC.
	EndsAt time.Time
	// Enabled reports whether the banner is currently enabled.
	Enabled bool
	// CreatedByStaffID identifies the creating staff member.
	CreatedByStaffID uuid.UUID
	// CreatedAt records when the announcement was created in UTC.
	CreatedAt time.Time
}

// DeliveryRecord represents a zero-PII delivery audit record stored in notif_deliveries.
type DeliveryRecord struct {
	// CreatedAt records when the delivery record was created in UTC.
	CreatedAt time.Time
	// ID is the typed identifier of the delivery attempt.
	ID DeliveryID
	// Stream identifies the sender stream used.
	Stream Stream
	// RecipientHMAC stores the keyed HMAC digest of the normalized recipient email.
	RecipientHMAC []byte
	// RecipientMasked stores a redacted display mask of the recipient email.
	RecipientMasked string
	// TemplateID identifies the rendered notification template.
	TemplateID string
	// TemplateMeta stores non-PII diagnostic metadata about template variables.
	TemplateMeta map[string]string
	// ProviderMessageID stores the upstream email provider message identifier.
	ProviderMessageID string
	// Status records the latest known delivery lifecycle state.
	Status DeliveryStatus
	// ErrorCode records any provider failure classification code.
	ErrorCode string
}

// SuppressionRecord represents a zero-PII email suppression entry stored in notif_suppressions.
type SuppressionRecord struct {
	// RecipientHMAC stores the keyed HMAC digest of the suppressed email address.
	RecipientHMAC []byte
	// Reason classifies why future sends to this recipient are suppressed.
	Reason SuppressionReason
	// CreatedAt records when suppression started in UTC.
	CreatedAt time.Time
	// LastProbeAt records the latest verification probe timestamp, if any.
	LastProbeAt *time.Time
}

// ListDeliveriesParams filters zero-PII notification delivery records for staff inspection.
type ListDeliveriesParams struct {
	// Stream optionally filters deliveries by a single sender Stream.
	Stream string
	// Streams optionally filters deliveries by one or more sender Streams.
	Streams []Stream
	// Status optionally filters deliveries by a single DeliveryStatus.
	Status string
	// Statuses optionally filters deliveries by one or more DeliveryStatuses.
	Statuses []DeliveryStatus
	// TemplateID optionally filters deliveries by template identifier.
	TemplateID string
	// ErrorCode optionally filters deliveries by provider failure classification code.
	ErrorCode string
	// RecipientEmail optionally hashes a lookup email internally for matching without storing PII.
	RecipientEmail string
	// RecipientHMAC optionally matches records by precomputed recipient HMAC digest.
	RecipientHMAC []byte
	// CreatedFrom optionally restricts results to deliveries created at or after this UTC instant.
	CreatedFrom *time.Time
	// CreatedTo optionally restricts results to deliveries created strictly before this UTC instant.
	CreatedTo *time.Time
	// Limit caps the maximum number of returned delivery records.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
	// Reason optionally records the staff audit reason when filtering by RecipientEmail.
	Reason string
}

// DeliveryPage carries a keyset-paginated slice of zero-PII notification delivery records.
type DeliveryPage struct {
	// Items holds the returned delivery records for this page.
	Items []DeliveryRecord
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListSuppressionsParams filters zero-PII recipient suppression records for staff inspection.
type ListSuppressionsParams struct {
	// RecipientEmail optionally hashes a lookup email internally for matching without storing PII.
	RecipientEmail string
	// SuppressionReasons optionally filters suppressions by one or more SuppressionReasons.
	SuppressionReasons []SuppressionReason
	// CreatedFrom optionally restricts results to suppressions created at or after this UTC instant.
	CreatedFrom *time.Time
	// CreatedTo optionally restricts results to suppressions created strictly before this UTC instant.
	CreatedTo *time.Time
	// Limit caps the maximum number of returned suppression records (default 50, max 200).
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
	// Reason records the staff audit justification.
	Reason string
}

// SuppressionPage carries a keyset-paginated slice of recipient suppression records.
type SuppressionPage struct {
	// Items holds the returned suppression records for this page.
	Items []SuppressionRecord
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// ListAnnouncementsParams filters site-wide banner announcements for staff inspection.
type ListAnnouncementsParams struct {
	// Severities optionally filters announcements by one or more Severity values.
	Severities []Severity
	// Enabled optionally filters announcements by enabled state when non-nil.
	Enabled *bool
	// LifecycleState optionally filters by active, scheduled, expired, or disabled lifecycle state.
	LifecycleState string
	// Limit caps the maximum number of returned announcements.
	Limit int32
	// PageToken carries an opaque keyset pagination cursor.
	PageToken string
	// Reason records the staff audit justification.
	Reason string
}

// AnnouncementPage carries a keyset-paginated slice of site-wide banner announcements.
type AnnouncementPage struct {
	// Items holds the returned announcements for this page.
	Items []Announcement
	// NextPageToken carries the opaque cursor for fetching the next page, or empty when complete.
	NextPageToken string
}

// SendOperationalNoticeInput carries validated staff fields to dispatch a bounded operational notice email.
type SendOperationalNoticeInput struct {
	// StaffActorID identifies the staff operator sending the notice.
	StaffActorID uuid.UUID
	// Title is the email subject and headline rendered by operational.notice.v1.
	Title string
	// MarkdownBody holds the CommonMark body rendered by operational.notice.v1.
	MarkdownBody string
	// ActionPath is an optional relative in-app CTA path starting with '/'.
	ActionPath string
	// ActionLabel is an optional CTA button label paired with ActionPath.
	ActionLabel string
	// RecipientEmails lists explicit recipient email addresses to target.
	RecipientEmails []string
	// UserIDs lists IAM customer user UUIDs resolved via DirectoryReader.
	UserIDs []uuid.UUID
	// Locale optionally pins the template locale for all recipients.
	Locale string
	// Mandatory routes the notice onto the transactional stream bypassing opt-out preferences when true.
	Mandatory bool
	// IdempotencyKey bounds retry deduplication across recipients for this broadcast.
	IdempotencyKey string
	// Reason records the mandatory staff audit justification.
	Reason string
}

// SendOperationalNoticeResult reports how many recipient emails were queued versus skipped.
type SendOperationalNoticeResult struct {
	// EnqueuedCount is the number of unique recipient emails enqueued onto notifications_default.
	EnqueuedCount int32
	// SkippedCount is the number of duplicate, missing, deleted, or email-less targets skipped.
	SkippedCount int32
}

// SupportedChannels returns the canonical allowlist of user-configurable notification delivery channels.
func SupportedChannels() []string {
	return []string{ChannelEmail, ChannelInApp}
}

// ValidStream reports whether s matches the open-set lowercase notification stream format.
func ValidStream(s Stream) bool {
	return streamPattern.MatchString(string(s))
}

// Valid reports whether s matches the open-set lowercase notification stream format.
func (s Stream) Valid() bool {
	return ValidStream(s)
}

// ValidCategory reports whether c matches the open-set uppercase notification category format.
func ValidCategory(c Category) bool {
	return categoryPattern.MatchString(string(c))
}

// Valid reports whether c matches the open-set uppercase notification category format.
func (c Category) Valid() bool {
	return ValidCategory(c)
}

// IsMandatory reports whether c is a built-in OSS category that bypasses user opt-out preferences.
// Custom categories registered through notifications/spi declare mandatory behavior on spi.CategorySpec.
func (c Category) IsMandatory() bool {
	switch c {
	case CategorySecurity, CategoryServiceMandatory:
		return true
	default:
		return false
	}
}

// ConfigurableCategories returns the built-in OSS user-toggleable notification preference categories.
func ConfigurableCategories() []Category {
	return []Category{CategoryTeam, CategoryOperational}
}

// IsConfigurable reports whether users may toggle delivery preferences for c among built-in OSS categories.
func (c Category) IsConfigurable() bool {
	return slices.Contains(ConfigurableCategories(), c)
}

// ValidInboxCategory reports whether c matches the open-set uppercase category format permitted for inbox items.
func (c Category) ValidInboxCategory() bool {
	return ValidCategory(c)
}

// Valid reports whether s is a recognized Severity level.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityWarning, SeverityCritical:
		return true
	default:
		return false
	}
}
