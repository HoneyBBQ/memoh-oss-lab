package public

// Stable machine-readable error codes owned by the notifications domain.
const (
	// CodeInvalidInput indicates validation failure on a notifications request or template payload.
	CodeInvalidInput = "notifications.invalid_input"
	// CodeInboxItemNotFound indicates the target personal inbox item does not exist.
	CodeInboxItemNotFound = "notifications.inbox_item_not_found"
	// CodeAnnouncementNotFound indicates the target site-wide announcement does not exist.
	CodeAnnouncementNotFound = "notifications.announcement_not_found"
	// CodeMandatoryCategory indicates the caller attempted to opt out of a mandatory legal or security category.
	CodeMandatoryCategory = "notifications.mandatory_category"
	// CodePreconditionFailed indicates a state or runtime precondition prevented the requested operation.
	CodePreconditionFailed = "notifications.precondition_failed"
	// CodeInvalidUnsubscribeToken indicates the email unsubscribe link token failed verification or expired.
	CodeInvalidUnsubscribeToken = "notifications.invalid_unsubscribe_token"
	// CodeStoreFailed indicates an unexpected persistence failure in notifications.
	CodeStoreFailed = "notifications.store_failed"
	// CodeDeliveryFailed indicates outbound email dispatch failed.
	CodeDeliveryFailed = "notifications.delivery_failed"
)
