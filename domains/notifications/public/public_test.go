package public_test

import (
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

type (
	externalCriticalPayload struct{}
	externalDefaultPayload  struct{}
	externalInboxPayload    struct{}
)

func (externalCriticalPayload) TemplateID() string   { return "ext.critical.v1" }
func (externalDefaultPayload) TemplateID() string    { return "ext.default.v1" }
func (externalInboxPayload) InboxTemplateID() string { return "inbox.ext.v1" }

func TestStreamsCategoriesAndQueues(t *testing.T) {
	t.Parallel()

	if notifpub.StreamTransactional != "transactional" {
		t.Fatalf("StreamTransactional = %q, want transactional", notifpub.StreamTransactional)
	}
	if notifpub.CriticalQueue != "notifications_critical" || notifpub.DefaultQueue != "notifications_default" {
		t.Fatalf("unexpected queue constants: %q / %q", notifpub.CriticalQueue, notifpub.DefaultQueue)
	}

	for _, s := range []notifpub.Stream{notifpub.StreamCriticalAuth, notifpub.StreamTransactional, notifpub.StreamOperationalDigest, "custom_stream_2"} {
		if !notifpub.ValidStream(s) || !s.Valid() {
			t.Errorf("ValidStream(%q) = false, want true", s)
		}
	}
	for _, s := range []notifpub.Stream{"", "a", "BAD", "1stream", "bad-stream", notifpub.Stream(strings.Repeat("a", 65))} {
		if notifpub.ValidStream(s) || s.Valid() {
			t.Errorf("ValidStream(%q) = true, want false", s)
		}
	}

	for _, c := range []notifpub.Category{
		notifpub.CategorySecurity, notifpub.CategoryServiceMandatory, notifpub.CategoryAccount,
		notifpub.CategoryTeam, notifpub.CategorySystem, notifpub.CategoryOperational,
		"CUSTOM_EXT", "BILLING",
	} {
		if !notifpub.ValidCategory(c) || !c.Valid() || !c.ValidInboxCategory() {
			t.Errorf("ValidCategory(%q) = false, want true", c)
		}
	}
	for _, c := range []notifpub.Category{"", "A", "lowercase", "1CAT", "BAD-CAT", notifpub.Category(strings.Repeat("C", 65))} {
		if notifpub.ValidCategory(c) || c.Valid() || c.ValidInboxCategory() {
			t.Errorf("ValidCategory(%q) = true, want false", c)
		}
	}

	if !notifpub.CategorySecurity.IsMandatory() || !notifpub.CategoryServiceMandatory.IsMandatory() {
		t.Fatal("expected built-in mandatory OSS categories to report IsMandatory=true")
	}
	if notifpub.CategoryTeam.IsMandatory() || notifpub.Category("BILLING_MANDATORY").IsMandatory() {
		t.Fatal("unexpected IsMandatory=true for non-OSS or configurable category")
	}
}

func TestUnsealedTemplatePayloadsAndPreferenceChannels(t *testing.T) {
	t.Parallel()

	var (
		_ notifpub.CriticalPayload = externalCriticalPayload{}
		_ notifpub.DefaultPayload  = externalDefaultPayload{}
		_ notifpub.InboxPayload    = externalInboxPayload{}
	)

	pref := notifpub.Preference{
		Category: notifpub.CategoryTeam,
		Channels: map[string]bool{
			notifpub.ChannelEmail: true,
			notifpub.ChannelInApp: false,
		},
	}
	patch := notifpub.PreferencePatch{
		Category: notifpub.CategoryOperational,
		Channels: map[string]bool{notifpub.ChannelEmail: false},
	}
	if !pref.Channels[notifpub.ChannelEmail] || pref.Channels[notifpub.ChannelInApp] || patch.Channels[notifpub.ChannelEmail] {
		t.Fatalf("unexpected preference channel values: %+v %+v", pref, patch)
	}

	inbox := notifpub.CreateInboxItemInput{
		Category:  notifpub.CategoryAccount,
		DedupKey:  "acct:welcome:1",
		Mandatory: true,
	}
	templated := notifpub.CreateTemplatedInboxInput{
		Category:  notifpub.CategorySystem,
		DedupKey:  "sys:notice:1",
		Mandatory: true,
		Payload:   externalInboxPayload{},
	}
	if inbox.DedupKey == "" || !inbox.Mandatory || templated.DedupKey == "" || !templated.Mandatory {
		t.Fatal("expected DedupKey and Mandatory fields on inbox inputs")
	}
}

func TestSensitiveEmailPayloadsFailClosedOnPlainJSONMarshal(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		payload any
	}{
		{
			name: "AuthOTPPayload",
			payload: notifpub.AuthOTPPayload{
				Code:         crypto.NewBearer("048291"),
				ValidMinutes: 10,
			},
		},
		{
			name: "EmailChangeConfirmPayload",
			payload: notifpub.EmailChangeConfirmPayload{
				VerifyCode:     crypto.NewBearer("918273"),
				NewEmailMasked: "n***@example.com",
				ValidMinutes:   15,
				CancelURL:      crypto.NewBearer("https://app.example.com/cancel#mc_ecc_secret"),
			},
		},
		{
			name: "SecurityAlertPayload_with_CancelURL",
			payload: notifpub.SecurityAlertPayload{
				AlertKind:     notifpub.SecurityAlertEmailChangeRequested,
				OccurredAtUTC: "2026-12-04T12:00:00Z",
				CancelURL:     crypto.NewBearer("https://app.example.com/cancel#mc_ecc_secret"),
			},
		},
		{
			name: "TeamInvitedPayload",
			payload: notifpub.TeamInvitedPayload{
				TeamName:    "Acme Labs",
				InviterName: "Alice",
				ActionPath:  crypto.NewBearer("/teams/invites/mc_inv_secret"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if raw, err := json.Marshal(tc.payload); !errors.Is(err, crypto.ErrBearerNotSerializable) {
				t.Fatalf("plain json.Marshal(%s) = (%q, %v), want ErrBearerNotSerializable", tc.name, string(raw), err)
			}
			raw, err := json.Marshal(tc.payload, json.WithMarshalers(crypto.RevealBearerMarshaler()))
			if err != nil {
				t.Fatalf("explicit RevealBearerMarshaler json.Marshal(%s) failed: %v", tc.name, err)
			}
			if len(raw) == 0 {
				t.Fatalf("expected non-empty JSON bytes for %s", tc.name)
			}
		})
	}

	// SecurityAlertPayload with empty CancelURL omits cancel_url via omitzero without error.
	noCancel := notifpub.SecurityAlertPayload{
		AlertKind:     notifpub.SecurityAlertPasskeyAdded,
		OccurredAtUTC: "2026-12-04T12:00:00Z",
	}
	raw, err := json.Marshal(noCancel)
	if err != nil {
		t.Fatalf("plain json.Marshal(SecurityAlertPayload without CancelURL) failed: %v", err)
	}
	if strings.Contains(string(raw), "cancel_url") {
		t.Fatalf("expected empty CancelURL to be omitted via omitzero, got %s", string(raw))
	}
}
