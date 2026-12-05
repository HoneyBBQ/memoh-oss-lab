// Package notiftest supplies a thread-safe in-memory store, reusable peer fakes,
// payload builders, and a loopback SMTP test server for notifications unit tests.
package notiftest

import (
	"cmp"
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

const (
	dedupStatusSending = "SENDING"
	dedupStatusSent    = "SENT"
)

var (
	_ ports.EmailStore         = (*MemStore)(nil)
	_ ports.InboxStore         = (*MemStore)(nil)
	_ ports.EventsStore        = (*MemStore)(nil)
	_ ports.AdminStore         = (*MemStore)(nil)
	_ ports.StateMetricsReader = (*MemStore)(nil)
)

type dedupEntry struct {
	status     string
	deliveryID public.DeliveryID
	updatedAt  time.Time
}

// StoreSnapshot captures a deep copy of MemStore collections for simulated transaction rollback.
type StoreSnapshot struct {
	announcements []public.Announcement
	suppressions  map[string]public.SuppressionRecord
	deliveries    []public.DeliveryRecord
	inboxItems    []public.InboxItem
	inboxByDedup  map[string]public.InboxItem
	prefs         map[string]public.Preference
}

// MemStore implements all notifications persistence ports in memory with mutex synchronization.
type MemStore struct {
	mu                  sync.Mutex
	dedup               map[string]dedupEntry
	cooldowns           map[string]time.Time
	deletedCooldownKeys []string
	suppressions        map[string]public.SuppressionRecord
	prefs               map[string]public.Preference
	deliveries          []public.DeliveryRecord
	inboxItems          []public.InboxItem
	inboxByDedup        map[string]public.InboxItem
	announcements       []public.Announcement
	dismissals          map[uuid.UUID]map[public.AnnouncementID]time.Time
	erasedUserIDs       []uuid.UUID

	activeAnnCalls  int
	lastAnnQ        ports.AnnouncementsListQuery
	lastDelivQ      ports.DeliveriesListQuery
	lastSupQ        ports.SuppressionsListQuery
	purgeCooldowns  int64
	purgeDedup      int64
	purgeDeliveries int64
	writeErr        error
}

// NewMemStore initializes an empty thread-safe in-memory notifications store.
func NewMemStore() *MemStore {
	return &MemStore{
		dedup:        make(map[string]dedupEntry),
		cooldowns:    make(map[string]time.Time),
		suppressions: make(map[string]public.SuppressionRecord),
		prefs:        make(map[string]public.Preference),
		inboxByDedup: make(map[string]public.InboxItem),
		dismissals:   make(map[uuid.UUID]map[public.AnnouncementID]time.Time),
	}
}

// Snapshot returns a deep copy of mutable store collections for rollback testing.
func (s *MemStore) Snapshot() StoreSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StoreSnapshot{
		announcements: cloneSlice(s.announcements, cloneAnnouncement),
		suppressions:  cloneMap(s.suppressions, cloneSuppression),
		deliveries:    cloneSlice(s.deliveries, cloneDelivery),
		inboxItems:    slices.Clone(s.inboxItems),
		inboxByDedup:  maps.Clone(s.inboxByDedup),
		prefs:         cloneMap(s.prefs, clonePreference),
	}
}

// Restore replaces mutable store collections from snap.
func (s *MemStore) Restore(snap StoreSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.announcements = cloneSlice(snap.announcements, cloneAnnouncement)
	s.suppressions = cloneMap(snap.suppressions, cloneSuppression)
	s.deliveries = cloneSlice(snap.deliveries, cloneDelivery)
	s.inboxItems = slices.Clone(snap.inboxItems)
	s.inboxByDedup = maps.Clone(snap.inboxByDedup)
	s.prefs = cloneMap(snap.prefs, clonePreference)
}

// NewRollbackTransactor returns a FakeGlobalTransactor that snapshots before each tx and restores on rollback.
func (s *MemStore) NewRollbackTransactor() *dbtest.FakeGlobalTransactor {
	var snap StoreSnapshot
	return &dbtest.FakeGlobalTransactor{
		OnBeforeGlobalTx: func(context.Context, *db.TxOptions) error {
			snap = s.Snapshot()
			return nil
		},
		OnGlobalRollback: func(context.Context, error) {
			s.Restore(snap)
		},
	}
}

// SetWriteErr injects an error returned by subsequent admin write mutations (nil clears it).
func (s *MemStore) SetWriteErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr = err
}

// SetPurgeCounts seeds synthetic row counts consumed by batched cleanup methods.
func (s *MemStore) SetPurgeCounts(cooldowns, dedup, deliveries int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeCooldowns, s.purgeDedup, s.purgeDeliveries = cooldowns, dedup, deliveries
}

// SeedDeliveries appends delivery records into the store.
func (s *MemStore) SeedDeliveries(recs ...public.DeliveryRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range recs {
		s.deliveries = append(s.deliveries, cloneDelivery(rec))
	}
}

// SeedSuppressions upserts suppression records into the store.
func (s *MemStore) SeedSuppressions(recs ...public.SuppressionRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range recs {
		s.suppressions[hex.EncodeToString(rec.RecipientHMAC)] = cloneSuppression(rec)
	}
}

// SeedInboxItems appends inbox items into the store.
func (s *MemStore) SeedInboxItems(items ...public.InboxItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inboxItems = append(s.inboxItems, items...)
}

// SeedAnnouncements upserts announcements by ID into the store.
func (s *MemStore) SeedAnnouncements(anns ...public.Announcement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ann := range anns {
		cp := cloneAnnouncement(ann)
		if idx := slices.IndexFunc(s.announcements, func(cur public.Announcement) bool { return cur.ID == cp.ID }); idx >= 0 {
			s.announcements[idx] = cp
			continue
		}
		s.announcements = append(s.announcements, cp)
	}
}

// SeedPreference inserts or replaces a preference row in the store.
func (s *MemStore) SeedPreference(pref public.Preference) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := clonePreference(pref)
	s.prefs[prefKey(cp.UserID, domain.ScopeTeamUUID(cp.ScopeTeamID), cp.Category)] = cp
}

// Deliveries returns a deep copy of all stored delivery records in insertion order.
func (s *MemStore) Deliveries() []public.DeliveryRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneSlice(s.deliveries, cloneDelivery)
}

// Suppressions returns a deep copy of all stored suppression records keyed by lowercase hex HMAC.
func (s *MemStore) Suppressions() map[string]public.SuppressionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneMap(s.suppressions, cloneSuppression)
}

// HasSuppression reports whether recipientHMAC currently has a suppression record.
func (s *MemStore) HasSuppression(recipientHMAC []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.suppressions[hex.EncodeToString(recipientHMAC)]
	return ok
}

// InboxItems returns a snapshot copy of all stored inbox items.
func (s *MemStore) InboxItems() []public.InboxItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.inboxItems)
}

// Announcements returns a deep copy of all stored announcements.
func (s *MemStore) Announcements() []public.Announcement {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneSlice(s.announcements, cloneAnnouncement)
}

// DeletedCooldownKeys returns a copy of cooldown keys rolled back via DeleteCooldown.
func (s *MemStore) DeletedCooldownKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.deletedCooldownKeys)
}

// ErasedUserIDs returns a copy of user IDs passed to EraseUserNotifications.
func (s *MemStore) ErasedUserIDs() []uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.erasedUserIDs)
}

// ActiveAnnouncementCalls returns how many times ListActiveAnnouncements queried the store.
func (s *MemStore) ActiveAnnouncementCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeAnnCalls
}

// LastAnnouncementsQuery returns the most recent AnnouncementsListQuery passed to ListAnnouncements.
func (s *MemStore) LastAnnouncementsQuery() ports.AnnouncementsListQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAnnQ
}

// LastDeliveriesQuery returns the most recent DeliveriesListQuery passed to ListDeliveries.
func (s *MemStore) LastDeliveriesQuery() ports.DeliveriesListQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastDelivQ
}

// LastSuppressionsQuery returns the most recent SuppressionsListQuery passed to ListSuppressions.
func (s *MemStore) LastSuppressionsQuery() ports.SuppressionsListQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSupQ
}

// --- ports.EmailStore ---

func (s *MemStore) ClaimDeliveryDedup(_ context.Context, _ db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now, staleBefore time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.dedup[dedupKey]; exists && (cur.status != dedupStatusSending || cur.updatedAt.After(staleBefore)) {
		return false, nil
	}
	s.dedup[dedupKey] = dedupEntry{status: dedupStatusSending, deliveryID: deliveryID, updatedAt: now.UTC()}
	return true, nil
}

func (s *MemStore) MarkDeliveryDedupSent(_ context.Context, _ db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.dedup[dedupKey]; exists && cur.deliveryID == deliveryID {
		cur.status = dedupStatusSent
		cur.updatedAt = now.UTC()
		s.dedup[dedupKey] = cur
	}
	return nil
}

func (s *MemStore) ReleaseDeliveryDedup(_ context.Context, _ db.GlobalExec, dedupKey string, deliveryID public.DeliveryID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.dedup[dedupKey]; exists && cur.deliveryID == deliveryID && cur.status == dedupStatusSending {
		delete(s.dedup, dedupKey)
	}
	return nil
}

func (s *MemStore) InsertDelivery(_ context.Context, _ db.GlobalExec, rec public.DeliveryRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deliveries = append(s.deliveries, cloneDelivery(rec))
	return nil
}

func (s *MemStore) UpdateDeliveryStatusByProviderMessageID(_ context.Context, _ db.GlobalExec, status public.DeliveryStatus, errorCode, providerMessageID string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	trimmedID := strings.TrimSpace(providerMessageID)
	if trimmedID == "" {
		return 0, nil
	}
	var updated int64
	for i := range s.deliveries {
		if s.deliveries[i].ProviderMessageID != trimmedID {
			continue
		}
		s.deliveries[i].Status = status
		if trimmedErr := strings.TrimSpace(errorCode); trimmedErr != "" {
			s.deliveries[i].ErrorCode = trimmedErr
		}
		updated++
	}
	return updated, nil
}

func (s *MemStore) GetSuppression(_ context.Context, _ db.GlobalReader, recipientHMAC []byte) (public.SuppressionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.suppressions[hex.EncodeToString(recipientHMAC)]
	if !ok {
		return public.SuppressionRecord{}, false, nil
	}
	return cloneSuppression(rec), true, nil
}

func (s *MemStore) UpsertSuppression(_ context.Context, _ db.GlobalExec, rec public.SuppressionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.suppressions[hex.EncodeToString(rec.RecipientHMAC)] = cloneSuppression(rec)
	return nil
}

func (s *MemStore) DeleteUnsubscribeSuppression(_ context.Context, _ db.GlobalExec, recipientHMAC []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hex.EncodeToString(recipientHMAC)
	if rec, ok := s.suppressions[k]; !ok || rec.Reason != public.SuppressionUnsubscribe {
		return false, nil
	}
	delete(s.suppressions, k)
	return true, nil
}

func (s *MemStore) TouchSuppressionProbe(_ context.Context, _ db.GlobalExec, recipientHMAC []byte, now, probeCutoff time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hex.EncodeToString(recipientHMAC)
	rec, ok := s.suppressions[k]
	if !ok || rec.Reason != public.SuppressionHardBounce || (rec.LastProbeAt != nil && rec.LastProbeAt.After(probeCutoff)) {
		return false, nil
	}
	ts := now.UTC()
	rec.LastProbeAt = &ts
	s.suppressions[k] = rec
	return true, nil
}

func (s *MemStore) AcquireCooldown(_ context.Context, _ db.GlobalExec, cooldownKey string, expiresAt, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.cooldowns[cooldownKey]; ok && exp.After(now) {
		return false, nil
	}
	s.cooldowns[cooldownKey] = expiresAt
	return true, nil
}

func (s *MemStore) DeleteCooldown(_ context.Context, _ db.GlobalExec, cooldownKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletedCooldownKeys = append(s.deletedCooldownKeys, cooldownKey)
	delete(s.cooldowns, cooldownKey)
	return nil
}

func (s *MemStore) PurgeExpiredCooldowns(_ context.Context, _ db.GlobalExec, _ time.Time, batchLimit int32) (int64, error) {
	return s.consumePurgeCount(&s.purgeCooldowns, batchLimit), nil
}

func (s *MemStore) PurgeAgedDeliveryDedup(_ context.Context, _ db.GlobalExec, _ time.Time, batchLimit int32) (int64, error) {
	return s.consumePurgeCount(&s.purgeDedup, batchLimit), nil
}

func (s *MemStore) PurgeAgedDeliveries(_ context.Context, _ db.GlobalExec, _ time.Time, batchLimit int32) (int64, error) {
	return s.consumePurgeCount(&s.purgeDeliveries, batchLimit), nil
}

// --- Preferences (shared by EmailStore & InboxStore) ---

func (s *MemStore) ListPreferences(_ context.Context, _ db.GlobalReader, userID, scopeTeamID uuid.UUID) ([]public.Preference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []public.Preference
	for _, p := range s.prefs {
		if p.UserID == userID && domain.ScopeTeamUUID(p.ScopeTeamID) == scopeTeamID {
			out = append(out, clonePreference(p))
		}
	}
	slices.SortFunc(out, func(a, b public.Preference) int { return cmp.Compare(a.Category, b.Category) })
	return out, nil
}

func (s *MemStore) GetPreference(_ context.Context, _ db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.prefs[prefKey(userID, scopeTeamID, category)]
	if !ok {
		return public.Preference{}, false, nil
	}
	return clonePreference(p), true, nil
}

func (s *MemStore) GetEffectivePreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error) {
	if scopeTeamID != uuid.Nil() {
		if p, ok, err := s.GetPreference(ctx, r, userID, scopeTeamID, category); ok || err != nil {
			return p, ok, err
		}
	}
	return s.GetPreference(ctx, r, userID, uuid.Nil(), category)
}

func (s *MemStore) UpsertPreference(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category, channels map[string]bool, now time.Time) (public.Preference, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var scopePtr *uuid.UUID
	if scopeTeamID != uuid.Nil() {
		cp := scopeTeamID
		scopePtr = &cp
	}
	p := public.Preference{
		UserID:      userID,
		ScopeTeamID: scopePtr,
		Category:    category,
		Channels:    maps.Clone(channels),
		UpdatedAt:   now.UTC(),
	}
	s.prefs[prefKey(userID, scopeTeamID, category)] = p
	return clonePreference(p), nil
}

func (s *MemStore) DeletePreference(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := prefKey(userID, scopeTeamID, category)
	if _, exists := s.prefs[k]; !exists {
		return false, nil
	}
	delete(s.prefs, k)
	return true, nil
}

func (s *MemStore) DeleteScopePreferences(_ context.Context, _ db.GlobalExec, userID, scopeTeamID uuid.UUID) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted int64
	for k, p := range s.prefs {
		if p.UserID == userID && domain.ScopeTeamUUID(p.ScopeTeamID) == scopeTeamID {
			delete(s.prefs, k)
			deleted++
		}
	}
	return deleted, nil
}

// --- ports.EventsStore & ports.StateMetricsReader ---

func (s *MemStore) EraseUserNotifications(_ context.Context, _ db.GlobalTx, userID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.erasedUserIDs = append(s.erasedUserIDs, userID)
	s.inboxItems = slices.DeleteFunc(s.inboxItems, func(it public.InboxItem) bool { return it.RecipientUserID == userID })
	prefix := userID.String() + "|"
	for k := range s.inboxByDedup {
		if strings.HasPrefix(k, prefix) {
			delete(s.inboxByDedup, k)
		}
	}
	for k, p := range s.prefs {
		if p.UserID == userID {
			delete(s.prefs, k)
		}
	}
	delete(s.dismissals, userID)
	return nil
}

func (s *MemStore) SampleStateMetrics(_ context.Context, _ db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sups := map[public.SuppressionReason]int64{
		public.SuppressionHardBounce:    0,
		public.SuppressionSpamComplaint: 0,
		public.SuppressionUnsubscribe:   0,
	}
	for _, rec := range s.suppressions {
		sups[rec.Reason]++
	}
	anns := map[public.Severity]int64{
		public.SeverityInfo:     0,
		public.SeverityWarning:  0,
		public.SeverityCritical: 0,
	}
	now := time.Now().UTC()
	for _, ann := range s.announcements {
		if isAnnouncementActive(ann, now) {
			anns[ann.Severity]++
		}
	}
	return ports.StateMetricsSnapshot{SuppressionsByReason: sups, AnnouncementsBySeverity: anns}, nil
}

func (s *MemStore) consumePurgeCount(counter *int64, batchLimit int32) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := min(*counter, int64(batchLimit))
	*counter -= n
	return n
}

func prefKey(userID, scopeID uuid.UUID, cat public.Category) string {
	return userID.String() + "|" + scopeID.String() + "|" + string(cat)
}
