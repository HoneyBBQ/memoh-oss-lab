package simlib

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateTargetSafety(t *testing.T) {
	t.Parallel()

	okURLs := map[string]string{
		"base-url":    "http://127.0.0.1:18080",
		"admin-url":   "http://localhost:18081",
		"mailpit-url": "http://[::1]:18025",
	}
	if err := ValidateTargetSafety(false, okURLs, "127.0.0.1:11025"); err != nil {
		t.Fatalf("expected loopback targets to pass: %v", err)
	}
	if err := ValidateTargetSafety(false, map[string]string{"base-url": "https://api.example.com"}, ""); !errors.Is(err, ErrRemoteTargetRefused) {
		t.Fatalf("expected ErrRemoteTargetRefused for remote URL, got %v", err)
	}
	if err := ValidateTargetSafety(false, nil, "smtp.example.com:587"); !errors.Is(err, ErrRemoteTargetRefused) {
		t.Fatalf("expected ErrRemoteTargetRefused for remote SMTP, got %v", err)
	}
	if err := ValidateTargetSafety(true, map[string]string{"base-url": "https://api.example.com"}, "smtp.example.com:587"); err != nil {
		t.Fatalf("expected allowRemote=true to pass, got %v", err)
	}
}

func TestOTPAndStatsHelpers(t *testing.T) {
	t.Parallel()

	code, err := ExtractOTPCode("Your verification code is: 654321\nValid for 10 min.")
	if err != nil || code != "654321" {
		t.Fatalf("ExtractOTPCode explicit = (%q, %v)", code, err)
	}
	fallback, err := ExtractOTPCode("Code 123456 expires soon")
	if err != nil || fallback != "123456" {
		t.Fatalf("ExtractOTPCode fallback = (%q, %v)", fallback, err)
	}
	if _, missingErr := ExtractOTPCode("no digits here"); missingErr == nil {
		t.Fatal("expected error for missing OTP")
	}

	rep := BuildLoadReport("tm_1", 10, 2.0, []float64{5, 10, 15, 20, 100}, 4, 1, 0)
	if rep.TotalRequests != 5 || rep.AchievedRPS != 2.5 || rep.P50LatencyMS != 15 || rep.P99LatencyMS != 100 {
		t.Fatalf("unexpected load report: %+v", rep)
	}

	if got := NormalizeSeedStaffID("01900000-0000-7000-8000-000000000020"); !strings.HasPrefix(got, "stf_") {
		t.Fatalf("expected stf_ prefix, got %q", got)
	}

	raw, err := BuildMultipartGalleryMessage("", "gal-1", RenderedEmailItem{
		TemplateID: "auth.otp.v1",
		Locale:     "en-US",
		Subject:    "Verify",
		TextBody:   "123456",
		HTMLBody:   "<p>123456</p>",
	})
	if err != nil || !strings.Contains(string(raw), "X-Memoh-Gallery-Run: gal-1") {
		t.Fatalf("unexpected MIME output: err=%v", err)
	}
}
