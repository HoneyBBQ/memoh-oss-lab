package seedlib

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestDeterministicCredentialsAndHelpers(t *testing.T) {
	t.Parallel()

	id1 := DeterministicUUIDv7(0x000, 1)
	id2 := DeterministicUUIDv7(0x000, 1)
	if id1 != id2 || id1.String() != "01900000-0000-7000-8000-000000000001" {
		t.Fatalf("unexpected deterministic UUIDv7: %s / %s", id1, id2)
	}
	reqID := DeterministicRequestID(0x401, 1)
	if parsed, err := telemetry.ParseRequestID(reqID); err != nil || parsed.String() != reqID {
		t.Fatalf("DeterministicRequestID = %q, want canonical req_ TypeID (%v)", reqID, err)
	}
	traceID := DeterministicTraceID(0x402, 1)
	if len(traceID) != 32 {
		t.Fatalf("DeterministicTraceID len = %d, want 32 (%q)", len(traceID), traceID)
	}
	if parsedTrace, err := trace.TraceIDFromHex(traceID); err != nil || !parsedTrace.IsValid() {
		t.Fatalf("DeterministicTraceID = %q, want valid non-zero W3C trace id (%v)", traceID, err)
	}

	sess := DeriveDevSessionSecret("customer-founder")
	if !iampub.IsSessionTokenShape(sess.Plaintext) || sess != DeriveDevSessionSecret("customer-founder") {
		t.Fatalf("unexpected deterministic session secret: %+v", sess)
	}

	pat := DeriveDevStructuredSecret("mc_pat_live", "founder-primary")
	if !strings.HasPrefix(pat.Plaintext, "mc_pat_live_") || !strings.HasPrefix(pat.DisplayPrefix, "mc_pat_live_") {
		t.Fatalf("unexpected structured secret: %+v", pat)
	}
	if pat != DeriveDevStructuredSecret("mc_pat_live", "founder-primary") {
		t.Fatal("structured secret derivation is not deterministic")
	}

	if got := ResolveCredentialEnv("  "); got != iampub.EnvLive {
		t.Fatalf("ResolveCredentialEnv(blank) = %q, want %q", got, iampub.EnvLive)
	}
	if got := ResolveCredentialEnv(" test "); got != "test" {
		t.Fatalf("ResolveCredentialEnv(test) = %q, want test", got)
	}
}

func TestProfileAndFormattingHelpers(t *testing.T) {
	t.Parallel()

	if p, err := ParseProfile(" minimal "); err != nil || p != ProfileMinimal {
		t.Fatalf("ParseProfile(minimal) = (%q, %v)", p, err)
	}
	if p, err := ParseProfile("RICH"); err != nil || p != ProfileRich {
		t.Fatalf("ParseProfile(RICH) = (%q, %v)", p, err)
	}
	if _, err := ParseProfile("unknown"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("ParseProfile(unknown) = %v, want %v", err, ErrInvalidProfile)
	}

	if got := FirstNonEmpty("", "  ", "postgres://a", "postgres://b"); got != "postgres://a" {
		t.Fatalf("FirstNonEmpty = %q", got)
	}
	if got := FormatListenURL(":18080", "fallback"); got != "http://127.0.0.1:18080" {
		t.Fatalf("FormatListenURL(:18080) = %q", got)
	}
	if got := FormatListenURL("https://example.com", "fallback"); got != "https://example.com" {
		t.Fatalf("FormatListenURL(https) = %q", got)
	}

	var buf bytes.Buffer
	if err := WriteJSONReport(&buf, map[string]int{"users": 1}); err != nil {
		t.Fatalf("WriteJSONReport: %v", err)
	}
	if !strings.Contains(buf.String(), `"users": 1`) {
		t.Fatalf("unexpected JSON report: %s", buf.String())
	}

	buf.Reset()
	err := WriteCheatSheet(&buf, CheatSheetSpec{
		Title:  "=== Title ===",
		Footer: "=============",
		Sections: []CheatSheetSection{
			{Lines: []string{"Line 1"}},
			{Header: "--- Empty ---", Lines: nil},
			{Header: "--- Sec ---", Lines: []string{"Line 2"}},
		},
	})
	if err != nil {
		t.Fatalf("WriteCheatSheet: %v", err)
	}
	want := "\n=== Title ===\nLine 1\n\n--- Sec ---\nLine 2\n=============\n"
	if buf.String() != want {
		t.Fatalf("WriteCheatSheet mismatch:\ngot:\n%q\nwant:\n%q", buf.String(), want)
	}
}
