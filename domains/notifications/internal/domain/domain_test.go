package domain_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

func TestUserPreferencesOpenChannelsInheritanceAndCustomCategories(t *testing.T) {
	t.Parallel()

	uid := uuid.NewV7()
	teamID := uuid.NewV7()
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)

	catReg, err := domain.NewCategoryRegistry(
		notifspi.CategorySpec{
			Category:            "CUSTOM_ALERT",
			Mandatory:           false,
			DefaultEmailEnabled: false,
			DefaultInAppEnabled: true,
		},
		notifspi.CategorySpec{
			Category:            "CUSTOM_MANDATORY",
			Mandatory:           true,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
	)
	if err != nil {
		t.Fatalf("NewCategoryRegistry failed: %v", err)
	}

	globalPersisted := []public.Preference{
		{
			UserID:   uid,
			Category: public.CategoryOperational,
			Channels: map[string]bool{public.ChannelEmail: false, public.ChannelInApp: true},
		},
	}
	teamPersisted := []public.Preference{
		{
			UserID:      uid,
			ScopeTeamID: &teamID,
			Category:    public.CategoryTeam,
			Channels:    map[string]bool{public.ChannelEmail: true, public.ChannelInApp: false},
		},
	}

	prefs, err := domain.NewUserPreferences(uid, &teamID, catReg, globalPersisted, teamPersisted)
	if err != nil {
		t.Fatalf("NewUserPreferences failed: %v", err)
	}
	effective := prefs.Effective()
	byCat := make(map[public.Category]public.Preference, len(effective))
	for _, p := range effective {
		byCat[p.Category] = p
	}
	// Mandatory categories must not appear in configurable effective preferences.
	for _, mandatory := range []public.Category{public.CategorySecurity, public.CategoryServiceMandatory, "CUSTOM_MANDATORY"} {
		if _, found := byCat[mandatory]; found {
			t.Fatalf("mandatory category %q should not be in Effective()", mandatory)
		}
	}
	// Team scope inherits global OPERATIONAL email=false!
	if byCat[public.CategoryOperational].Channels[public.ChannelEmail] {
		t.Fatalf("expected team OPERATIONAL to inherit global email=false, got %+v", byCat[public.CategoryOperational])
	}
	// Team override for TEAM in_app=false wins over default!
	if byCat[public.CategoryTeam].Channels[public.ChannelInApp] {
		t.Fatalf("expected team TEAM in_app=false, got %+v", byCat[public.CategoryTeam])
	}
	// Custom extension category defaults respected!
	if byCat["CUSTOM_ALERT"].Channels[public.ChannelEmail] || !byCat["CUSTOM_ALERT"].Channels[public.ChannelInApp] {
		t.Fatalf("unexpected CUSTOM_ALERT defaults: %+v", byCat["CUSTOM_ALERT"])
	}

	// Reject mandatory category patches (built-in and extension).
	for _, mandatory := range []public.Category{public.CategorySecurity, public.CategoryServiceMandatory, "CUSTOM_MANDATORY"} {
		_, patchErr := prefs.ApplyPatches([]public.PreferencePatch{
			{Category: mandatory, Channels: map[string]bool{public.ChannelEmail: false}},
		}, now)
		_ = apperrtest.RequireError(t, patchErr, apperr.KindInvalidInput, public.CodeMandatoryCategory)
	}

	// Reject unknown category and non-allowlisted / fabricated channel keys.
	_, err = prefs.ApplyPatches([]public.PreferencePatch{
		{Category: "UNREGISTERED_CAT", Channels: map[string]bool{public.ChannelEmail: false}},
	}, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	for _, badChannel := range []string{"BAD-CHANNEL", "webhook", "slack", "sms", "evil_key_1"} {
		_, err = prefs.ApplyPatches([]public.PreferencePatch{
			{Category: public.CategoryTeam, Channels: map[string]bool{badChannel: true}},
		}, now)
		_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)
	}

	// Reject oversized DoS map with 150 fabricated channel keys ("evil_key_1".."evil_key_150").
	evilMap := make(map[string]bool, 150)
	for i := 1; i <= 150; i++ {
		evilMap[fmt.Sprintf("evil_key_%d", i)] = true
	}
	_, err = prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategoryTeam, Channels: evilMap},
	}, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Reject duplicate normalized channel keys in a single patch.
	_, err = prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategoryTeam, Channels: map[string]bool{"email": true, "EMAIL": false}},
	}, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Reject oversized patches slice.
	tooManyPatches := make([]public.PreferencePatch, domain.MaxPreferencePatches+1)
	for i := range tooManyPatches {
		tooManyPatches[i] = public.PreferencePatch{Category: public.CategoryTeam, Channels: map[string]bool{public.ChannelEmail: true}}
	}
	_, err = prefs.ApplyPatches(tooManyPatches, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// Reject combining reset_to_default with non-empty channels, or resetting mandatory category.
	_, err = prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategoryTeam, Channels: map[string]bool{public.ChannelEmail: true}, ResetToDefault: true},
	}, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	_, err = prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategorySecurity, ResetToDefault: true},
	}, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeMandatoryCategory)

	// Canonical channel patch preserves existing canonical channels.
	plan, err := prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategoryTeam, Channels: map[string]bool{public.ChannelEmail: false}},
	}, now)
	if err != nil || len(plan.Upserts) != 1 || len(plan.Resets) != 0 || plan.Upserts[0].Channels[public.ChannelEmail] || plan.Upserts[0].Channels[public.ChannelInApp] {
		t.Fatalf("ApplyPatches canonical failed: plan=%+v err=%v", plan, err)
	}

	// CategoryMetadata reports mandatory categories, canonical supported channels, and team override inheritance accurately.
	metaBeforeReset := make(map[public.Category]public.PreferenceCategoryMeta)
	for _, m := range prefs.CategoryMetadata() {
		metaBeforeReset[m.Category] = m
	}
	if !metaBeforeReset[public.CategorySecurity].Mandatory || !metaBeforeReset[public.CategorySecurity].Inherited {
		t.Fatalf("expected SECURITY metadata mandatory=true inherited=true, got %+v", metaBeforeReset[public.CategorySecurity])
	}
	if !slices.Equal(metaBeforeReset[public.CategoryTeam].SupportedChannels, []string{public.ChannelEmail, public.ChannelInApp}) {
		t.Fatalf("unexpected SupportedChannels: %v", metaBeforeReset[public.CategoryTeam].SupportedChannels)
	}
	if metaBeforeReset[public.CategoryTeam].Inherited {
		t.Fatalf("expected TEAM override to have Inherited=false before reset, got %+v", metaBeforeReset[public.CategoryTeam])
	}
	if !metaBeforeReset[public.CategoryOperational].Inherited {
		t.Fatalf("expected OPERATIONAL (no team override) to have Inherited=true, got %+v", metaBeforeReset[public.CategoryOperational])
	}

	// Per-category reset_to_default clears the team override so Inherited flips back to true.
	resetPlan, err := prefs.ApplyPatches([]public.PreferencePatch{
		{Category: public.CategoryTeam, ResetToDefault: true},
	}, now)
	if err != nil || len(resetPlan.Upserts) != 0 || !slices.Equal(resetPlan.Resets, []public.Category{public.CategoryTeam}) {
		t.Fatalf("ApplyPatches reset failed: plan=%+v err=%v", resetPlan, err)
	}
	for _, m := range prefs.CategoryMetadata() {
		if m.Category == public.CategoryTeam && !m.Inherited {
			t.Fatalf("expected TEAM Inherited=true after reset, got %+v", m)
		}
	}
}

func TestUnsubscribeTokenMintAndVerify(t *testing.T) {
	t.Parallel()

	secret := []byte("unit-test-unsubscribe-secret-32b")
	catReg := domain.MustDefaultCategoryRegistry()
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	uid := uuid.NewV7()
	teamID := uuid.NewV7()

	// Mandatory category cannot mint unsubscribe token.
	_, err := domain.MintUnsubscribeToken(secret, catReg, time.Hour, now, &uid, &teamID, public.CategorySecurity, "alice@example.com")
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeMandatoryCategory)

	tok, err := domain.MintUnsubscribeToken(secret, catReg, time.Hour, now, &uid, &teamID, public.CategoryOperational, "  Alice@Example.COM ")
	if err != nil {
		t.Fatalf("MintUnsubscribeToken failed: %v", err)
	}

	claims, err := domain.VerifyUnsubscribeToken(secret, catReg, now.Add(30*time.Minute), tok)
	if err != nil {
		t.Fatalf("VerifyUnsubscribeToken failed: %v", err)
	}
	if claims.UserID != uid.String() || claims.ScopeTeamID == nil || *claims.ScopeTeamID != teamID || claims.Email != "alice@example.com" || claims.Category != public.CategoryOperational {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Empty secret must fail closed on both mint and verify.
	for _, emptySecret := range [][]byte{nil, {}} {
		_, mintErr := domain.MintUnsubscribeToken(emptySecret, catReg, time.Hour, now, &uid, &teamID, public.CategoryOperational, "alice@example.com")
		_ = apperrtest.RequireError(t, mintErr, apperr.KindInternal, public.CodePreconditionFailed)

		_, verifyErr := domain.VerifyUnsubscribeToken(emptySecret, catReg, now, tok)
		_ = apperrtest.RequireError(t, verifyErr, apperr.KindInternal, public.CodePreconditionFailed)
	}

	// Tampered signature rejected.
	_, err = domain.VerifyUnsubscribeToken(secret, catReg, now, tok+"x")
	_ = apperrtest.RequireError(t, err, apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken)

	// Expired token rejected.
	_, err = domain.VerifyUnsubscribeToken(secret, catReg, now.Add(2*time.Hour), tok)
	_ = apperrtest.RequireError(t, err, apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken)
}

func TestAnnouncementInvariantsAndLocaleResolution(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	matcher := i18n.DefaultMatcher()
	staffID := uuid.NewV4()

	base := public.CreateAnnouncementInput{
		StaffActorID: staffID,
		Severity:     public.SeverityWarning,
		Locales: map[string]public.LocalizedText{
			"en-US": {Title: "Maintenance", Body: "Scheduled window"},
			"zh-CN": {Title: "系统维护", Body: "计划维护窗口"},
		},
		ActionPath:  "/status",
		StartsAt:    now,
		EndsAt:      now.Add(time.Hour),
		AuditReason: "Planned DB upgrade",
	}

	noDefault := base
	noDefault.Locales = map[string]public.LocalizedText{
		"zh-CN": {Title: "系统维护", Body: "计划维护窗口"},
	}
	_, err := domain.NewAnnouncement(noDefault, matcher.ValidateSupported, matcher.DefaultLocale(), now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	badWindow := base
	badWindow.EndsAt = badWindow.StartsAt
	_, err = domain.NewAnnouncement(badWindow, matcher.ValidateSupported, matcher.DefaultLocale(), now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	badPath := base
	badPath.ActionPath = "https://evil.example/phish"
	_, err = domain.NewAnnouncement(badPath, matcher.ValidateSupported, matcher.DefaultLocale(), now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	for _, badReason := range []string{"", " ", "abc", "bad\x00reason"} {
		badReasonIn := base
		badReasonIn.AuditReason = badReason
		_, err = domain.NewAnnouncement(badReasonIn, matcher.ValidateSupported, matcher.DefaultLocale(), now)
		_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	}

	ann, err := domain.NewAnnouncement(base, matcher.ValidateSupported, matcher.DefaultLocale(), now)
	if err != nil {
		t.Fatalf("NewAnnouncement failed: %v", err)
	}
	zh := ann.ResolveLocale("zh-CN", matcher.DefaultLocale())
	if zh.ResolvedLocale != "zh-CN" || zh.Title != "系统维护" {
		t.Fatalf("unexpected zh-CN resolution: %+v", zh)
	}
	fallback := ann.ResolveLocale("fr-FR", matcher.DefaultLocale())
	if fallback.ResolvedLocale != "en-US" || fallback.Title != "Maintenance" {
		t.Fatalf("unexpected fallback resolution: %+v", fallback)
	}

	for _, tc := range []struct {
		in   string
		want string
	}{
		{" active ", domain.LifecycleActive},
		{"scheduled", domain.LifecycleScheduled},
		{"EXPIRED", domain.LifecycleExpired},
		{" disabled ", domain.LifecycleDisabled},
		{"", ""},
	} {
		if got, lErr := domain.NormalizeLifecycleState(tc.in); lErr != nil || got != tc.want {
			t.Fatalf("NormalizeLifecycleState(%q) = (%q, %v), want %q", tc.in, got, lErr, tc.want)
		}
	}
	if _, lErr := domain.NormalizeLifecycleState("BOGUS"); lErr == nil {
		t.Fatal("expected invalid lifecycle_state error")
	}

	activeEnabled := public.Announcement{Enabled: true, StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Minute)}
	activeDisabled := public.Announcement{Enabled: false, StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Minute)}
	scheduledEnabled := public.Announcement{Enabled: true, StartsAt: now.Add(time.Minute), EndsAt: now.Add(2 * time.Minute)}
	expiredEnabled := public.Announcement{Enabled: true, StartsAt: now.Add(-2 * time.Minute), EndsAt: now.Add(-time.Minute)}
	if !domain.MatchesLifecycleState(activeEnabled, domain.LifecycleActive, now) || domain.MatchesLifecycleState(activeDisabled, domain.LifecycleActive, now) {
		t.Fatal("ACTIVE must match enabled active announcements and exclude disabled announcements")
	}
	if !domain.MatchesLifecycleState(activeDisabled, domain.LifecycleDisabled, now) || domain.MatchesLifecycleState(activeEnabled, domain.LifecycleDisabled, now) {
		t.Fatal("DISABLED must match disabled announcements only")
	}
	if !domain.MatchesLifecycleState(scheduledEnabled, domain.LifecycleScheduled, now) || !domain.MatchesLifecycleState(expiredEnabled, domain.LifecycleExpired, now) {
		t.Fatal("SCHEDULED and EXPIRED lifecycle checks failed")
	}

	baseUpdate := public.UpdateAnnouncementInput{
		ID:         ann.Record.ID,
		Severity:   public.SeverityCritical,
		Locales:    base.Locales,
		ActionPath: "/incidents/42",
		StartsAt:   now,
		EndsAt:     now.Add(2 * time.Hour),
		Enabled:    false,
		Reason:     "Escalate maintenance severity",
	}
	updatedRec, err := domain.ValidateAnnouncementUpdate(baseUpdate, matcher.ValidateSupported, matcher.DefaultLocale())
	if err != nil || updatedRec.ID != ann.Record.ID || updatedRec.Severity != public.SeverityCritical || updatedRec.Enabled {
		t.Fatalf("ValidateAnnouncementUpdate failed: rec=%+v err=%v", updatedRec, err)
	}
}

func TestInboxItemSuppressionAndFilterValidators(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	uid := uuid.NewV7()

	_, err := domain.NewInboxItem(public.CreateInboxItemInput{
		RecipientUserID: uid,
		Category:        public.CategoryTeam,
		Title:           "Invite",
		Body:            "You were invited",
		ActionPath:      "//evil.example",
	}, "en-US", now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	item, err := domain.NewInboxItem(public.CreateInboxItemInput{
		RecipientUserID: uid,
		Category:        public.CategoryTeam,
		Title:           "Invite",
		Body:            "You were invited",
		ActionPath:      "/teams/123",
	}, "en-US", now)
	if err != nil || item.Severity != public.SeverityInfo || item.ActionPath != "/teams/123" {
		t.Fatalf("NewInboxItem failed: item=%+v err=%v", item, err)
	}

	var pol domain.SuppressionPolicy
	_, err = pol.NewSuppressionRecord("Alice@Example.COM", "UNKNOWN", func(s string) []byte { return []byte(s) }, now)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	rec, err := pol.NewSuppressionRecord("  Alice@Example.COM ", public.SuppressionHardBounce, func(s string) []byte { return []byte("hmac:" + s) }, now)
	if err != nil || string(rec.RecipientHMAC) != "hmac:alice@example.com" {
		t.Fatalf("NewSuppressionRecord failed: rec=%+v err=%v", rec, err)
	}

	streams, err := domain.NormalizeStreamFilter([]public.Stream{" TRANSACTIONAL ", "transactional"}, "")
	if err != nil || len(streams) != 1 || streams[0] != "transactional" {
		t.Fatalf("NormalizeStreamFilter = (%v, %v)", streams, err)
	}
	if _, badErr := domain.NormalizeStreamFilter([]public.Stream{"BAD-STREAM"}, ""); badErr == nil {
		t.Fatal("expected invalid stream filter error")
	}
	if _, badErr := domain.NormalizeDeliveryStatusFilter([]public.DeliveryStatus{"BOGUS"}, ""); badErr == nil {
		t.Fatal("expected invalid delivery status filter error")
	}
	if _, badErr := domain.NormalizeSuppressionReasonFilter([]public.SuppressionReason{"BOGUS"}); badErr == nil {
		t.Fatal("expected invalid suppression reason filter error")
	}
}

func TestResolveEffectiveChannelInheritanceFallbackAndErrors(t *testing.T) {
	t.Parallel()

	catReg, err := domain.NewCategoryRegistry(notifspi.CategorySpec{
		Category:            "CUSTOM_DIGEST",
		DefaultEmailEnabled: false,
		DefaultInAppEnabled: true,
	})
	if err != nil {
		t.Fatalf("NewCategoryRegistry: %v", err)
	}
	teamID := uuid.NewV7()

	// 1. No persisted preference falls back to category default.
	got, err := domain.ResolveEffectiveChannel(
		catReg, "CUSTOM_DIGEST", public.ChannelEmail, &teamID,
		func(uuid.UUID) (public.Preference, bool, error) { return public.Preference{}, false, nil },
		func() (public.Preference, bool, error) {
			t.Fatal("unexpected global fallback")
			return public.Preference{}, false, nil
		},
	)
	if err != nil || got {
		t.Fatalf("no row default = (%v, %v), want (false, nil)", got, err)
	}

	// 2. Team row explicitly sets channel -> returns team value without calling loadGlobal.
	got, err = domain.ResolveEffectiveChannel(
		catReg, "CUSTOM_DIGEST", public.ChannelEmail, &teamID,
		func(scopeID uuid.UUID) (public.Preference, bool, error) {
			if scopeID != teamID {
				t.Fatalf("scopeID = %s, want %s", scopeID, teamID)
			}
			return public.Preference{ScopeTeamID: &teamID, Channels: map[string]bool{public.ChannelEmail: true}}, true, nil
		},
		func() (public.Preference, bool, error) {
			t.Fatal("unexpected global fallback")
			return public.Preference{}, false, nil
		},
	)
	if err != nil || !got {
		t.Fatalf("team override = (%v, %v), want (true, nil)", got, err)
	}

	// 3. Team row omits channel -> falls back to global row before category default.
	globalCalled := false
	got, err = domain.ResolveEffectiveChannel(
		catReg, public.CategoryTeam, public.ChannelEmail, &teamID,
		func(uuid.UUID) (public.Preference, bool, error) {
			return public.Preference{ScopeTeamID: &teamID, Channels: map[string]bool{public.ChannelInApp: false}}, true, nil
		},
		func() (public.Preference, bool, error) {
			globalCalled = true
			return public.Preference{Channels: map[string]bool{public.ChannelEmail: false}}, true, nil
		},
	)
	if err != nil || got || !globalCalled {
		t.Fatalf("team->global fallback = (%v, %v, globalCalled=%v), want (false, nil, true)", got, err, globalCalled)
	}

	// 4. Error propagation from loadEffective and loadGlobal.
	sentinel := errors.New("store read error")
	if _, err := domain.ResolveEffectiveChannel(
		catReg, public.CategoryTeam, public.ChannelInApp, &teamID,
		func(uuid.UUID) (public.Preference, bool, error) { return public.Preference{}, false, sentinel },
		nil,
	); !errors.Is(err, sentinel) {
		t.Fatalf("loadEffective err = %v, want %v", err, sentinel)
	}
	if _, err := domain.ResolveEffectiveChannel(
		catReg, public.CategoryTeam, public.ChannelInApp, &teamID,
		func(uuid.UUID) (public.Preference, bool, error) {
			return public.Preference{ScopeTeamID: &teamID, Channels: map[string]bool{public.ChannelEmail: true}}, true, nil
		},
		func() (public.Preference, bool, error) { return public.Preference{}, false, sentinel },
	); !errors.Is(err, sentinel) {
		t.Fatalf("loadGlobal err = %v, want %v", err, sentinel)
	}

	// 5. DefaultChannelsForCategory returns defaults for registered and unregistered categories.
	if ch := domain.DefaultChannelsForCategory(catReg, "CUSTOM_DIGEST"); ch[public.ChannelEmail] || !ch[public.ChannelInApp] {
		t.Fatalf("unexpected CUSTOM_DIGEST defaults: %+v", ch)
	}
	if ch := domain.DefaultChannelsForCategory(catReg, "UNKNOWN"); !ch[public.ChannelEmail] || !ch[public.ChannelInApp] {
		t.Fatalf("unexpected UNKNOWN defaults: %+v", ch)
	}
}
