package store_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/db/migrations"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/store"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

func TestInboxAnd4NFPreferencesWithForceRLSOnPostgres(t *testing.T) {
	ctx := t.Context()
	dbtest.RequirePostgres(t)

	cluster := dbtest.StartCluster(t, dbtest.ClusterSpec{
		Migrate: func(mCtx context.Context, cfg db.MigrateConfig) error {
			return db.MigrateUp(mCtx, cfg, migrations.FS, ".")
		},
	})

	pools := cluster.NewDatabase(t).OpenRolePools(t)
	st := store.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	userA := uuid.NewV7()
	userB := uuid.NewV7()
	teamA := uuid.NewV7()

	// 1. Insert free-text + templated inbox items with dedup key under actor RLS for userA.
	var insertedID public.InboxItemID
	if err := pools.App.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return db.WithActorScope(txCtx, tx, userA, func(aCtx context.Context) error {
			item, dedup, err := st.InsertInboxItem(aCtx, tx, ports.StoredInboxItem{
				Item: public.InboxItem{
					ID:              public.NewInboxItemID(),
					RecipientUserID: userA,
					ScopeTeamID:     &teamA,
					Category:        public.CategoryAccount,
					Severity:        public.SeverityInfo,
					Locale:          public.LocaleEnUS,
					Title:           "Welcome",
					Body:            "Hello from PG18",
					ActionPath:      "/settings",
					CreatedAt:       now,
				},
			}, "dedup:welcome:1")
			if err != nil || dedup {
				t.Fatalf("InsertInboxItem(1): dedup=%v err=%v", dedup, err)
			}
			if item.TemplateID != "" || len(item.TemplateParams) != 0 {
				t.Fatalf("expected NULL template metadata on free-text row, got (%q, %q)", item.TemplateID, string(item.TemplateParams))
			}
			insertedID = item.Item.ID

			dupItem, dedup2, err := st.InsertInboxItem(aCtx, tx, ports.StoredInboxItem{
				Item: public.InboxItem{
					ID:              public.NewInboxItemID(),
					RecipientUserID: userA,
					ScopeTeamID:     &teamA,
					Category:        public.CategoryAccount,
					Severity:        public.SeverityInfo,
					Locale:          public.LocaleEnUS,
					Title:           "Duplicate",
					Body:            "Should return original",
					CreatedAt:       now,
				},
			}, "dedup:welcome:1")
			if err != nil || !dedup2 || dupItem.Item.ID != insertedID {
				t.Fatalf("InsertInboxItem(dup): id=%s dedup=%v err=%v", dupItem.Item.ID, dedup2, err)
			}

			tplItem, tplDedup, err := st.InsertInboxItem(aCtx, tx, ports.StoredInboxItem{
				Item: public.InboxItem{
					ID:              public.NewInboxItemID(),
					RecipientUserID: userA,
					Category:        public.CategorySecurity,
					Severity:        public.SeverityWarning,
					Locale:          public.LocaleEnUS,
					Title:           "Passkey added",
					Body:            "A passkey was added.",
					CreatedAt:       now.Add(time.Second),
				},
				TemplateID:     public.TemplateInboxSecurityAlertV1,
				TemplateParams: []byte(`{"alert_kind":"passkey_added","occurred_at_utc":"2026-12-07T12:00:00Z"}`),
			}, "")
			if err != nil || tplDedup {
				t.Fatalf("InsertInboxItem(templated): dedup=%v err=%v", tplDedup, err)
			}
			if tplItem.TemplateID != public.TemplateInboxSecurityAlertV1 || len(tplItem.TemplateParams) == 0 {
				t.Fatalf("expected round-tripped template metadata, got (%q, %q)", tplItem.TemplateID, string(tplItem.TemplateParams))
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithinGlobalTx(inbox): %v", err)
	}

	// 2. FORCE RLS prevents userB from reading userA's inbox items.
	if err := pools.App.WithinActorRead(ctx, userB, func(aCtx context.Context, r db.GlobalReader) error {
		rows, err := st.ListInboxItems(aCtx, r, ports.InboxListQuery{
			RecipientUserID: userA,
			ReadState:       public.ReadStateAll,
			PageLimit:       10,
		})
		if err != nil {
			return err
		}
		if len(rows) != 0 {
			t.Fatalf("FORCE RLS violation: userB saw %d items belonging to userA", len(rows))
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinActorRead(userB): %v", err)
	}

	// 3. 4NF UNIQUE NULLS NOT DISTINCT upsert on global (scope_team_id IS NULL) and team scopes.
	if err := pools.App.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return db.WithActorScope(txCtx, tx, userA, func(aCtx context.Context) error {
			if _, err := st.UpsertChannelPreference(aCtx, tx, public.ChannelPreferenceEntry{
				ID:        uuid.NewV7(),
				UserID:    userA,
				Category:  public.CategoryAccount,
				Channel:   public.ChannelInApp,
				Enabled:   false,
				UpdatedAt: now,
			}); err != nil {
				return err
			}
			// Upserting same global cell updates in place (NULLS NOT DISTINCT), leaving sibling channel intact.
			if _, err := st.UpsertChannelPreference(aCtx, tx, public.ChannelPreferenceEntry{
				ID:        uuid.NewV7(),
				UserID:    userA,
				Category:  public.CategoryAccount,
				Channel:   public.ChannelInApp,
				Enabled:   true,
				UpdatedAt: now.Add(time.Minute),
			}); err != nil {
				return err
			}
			if _, err := st.UpsertChannelPreference(aCtx, tx, public.ChannelPreferenceEntry{
				ID:          uuid.NewV7(),
				UserID:      userA,
				ScopeTeamID: &teamA,
				Category:    public.CategoryAccount,
				Channel:     public.ChannelInApp,
				Enabled:     false,
				UpdatedAt:   now.Add(2 * time.Minute),
			}); err != nil {
				return err
			}
			rows, err := st.ListUserPreferencesForScopes(aCtx, tx, userA, &teamA)
			if err != nil {
				return err
			}
			if len(rows) != 2 {
				t.Fatalf("expected exactly 2 4NF rows (1 global updated in place + 1 team), got %d", len(rows))
			}
			effTeam, found, err := st.GetEffectiveChannelPreference(aCtx, tx, userA, &teamA, public.CategoryAccount, public.ChannelInApp)
			if err != nil || !found || effTeam.Enabled {
				t.Fatalf("expected team override false, got (%+v, found=%v, err=%v)", effTeam, found, err)
			}
			effGlobal, found, err := st.GetEffectiveChannelPreference(aCtx, tx, userA, nil, public.CategoryAccount, public.ChannelInApp)
			if err != nil || !found || !effGlobal.Enabled {
				t.Fatalf("expected global override true, got (%+v, found=%v, err=%v)", effGlobal, found, err)
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("WithinGlobalTx(4NF prefs): %v", err)
	}

	// 4. EraseUserNotifications clears both inbox items and 4NF preferences for userA.
	if err := pools.App.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return db.WithActorScope(txCtx, tx, userA, func(aCtx context.Context) error {
			return st.EraseUserNotifications(aCtx, tx, userA)
		})
	}); err != nil {
		t.Fatalf("EraseUserNotifications: %v", err)
	}
	if err := pools.App.WithinActorRead(ctx, userA, func(aCtx context.Context, r db.GlobalReader) error {
		cnt, err := st.CountUnreadInboxItems(aCtx, r, userA, nil)
		if err != nil || cnt != 0 {
			t.Fatalf("after erasure unread count = (%d, %v), want (0, nil)", cnt, err)
		}
		prefs, err := st.ListUserPreferencesForScopes(aCtx, r, userA, &teamA)
		if err != nil || len(prefs) != 0 {
			t.Fatalf("after erasure prefs = (%d, %v), want (0, nil)", len(prefs), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinActorRead(after erasure): %v", err)
	}
}
