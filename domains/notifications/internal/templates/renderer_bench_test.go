package templates

import (
	"flag"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

const (
	benchSmallRenderRuns    = 16
	benchLargeEmailRuns     = 2
	benchLarge5MBNoticeRuns = 1
	largeNoticeLineCount    = 500
	largeLinePadBytes       = 10 * 1024

	// Deterministic hardware-independent allocation ceilings (verified under standard and -race builds).
	maxAuthOTPAllocs          int64 = 350
	maxAuthOTPBytes           int64 = 48 * 1024
	maxInboxNoticeAllocs      int64 = 48
	maxInboxNoticeBytes       int64 = 4 * 1024
	maxLargeOperationalAllocs int64 = 8500
	maxLargeOperationalBytes  int64 = 3 * 1024 * 1024
	maxLarge5MBPayloadAllocs  int64 = 96
	maxLarge5MBPayloadBytes   int64 = 48 * 1024 * 1024
)

var (
	sharedBenchRenderer = sync.OnceValues(func() (*Renderer, error) {
		return NewRenderer(Options{FrontendBaseURL: "https://app.example.com"})
	})

	shared500LineOperationalPayload = sync.OnceValue(build500LineOperationalPayload)

	sharedLarge5MBNoticeFixture = sync.OnceValue(buildLarge5MBNoticeFixture)
)

type large5MBNoticeFixture struct {
	rawJSON      []byte
	inboxPayload public.SystemNoticeInboxPayload
}

func mustBenchRenderer(tb testing.TB) *Renderer {
	tb.Helper()
	r, err := sharedBenchRenderer()
	if err != nil {
		tb.Fatalf("NewRenderer failed: %v", err)
	}
	return r
}

func build500LineOperationalPayload() public.OperationalNoticePayload {
	var sb strings.Builder
	sb.Grow(largeNoticeLineCount * 64)
	for i := range largeNoticeLineCount {
		sb.WriteString("- Region node ")
		sb.WriteString(strconv.Itoa(i + 1))
		sb.WriteString(": control-plane check healthy (status=ok)\n")
	}
	return public.OperationalNoticePayload{
		Title:        "Scheduled Maintenance Report (500 Regions)",
		MarkdownBody: sb.String(),
		ActionPath:   "/settings/status",
		ActionLabel:  "Inspect Status",
	}
}

func buildLarge5MBNoticeFixture() large5MBNoticeFixture {
	const (
		title       = "Large Operational Fanout Digest (500 Lines / 5 MB)"
		actionPath  = "/settings/status"
		actionLabel = "Open Digest"
		unit        = "operational-event-status-ok "
	)
	segment := strings.Repeat(unit, largeLinePadBytes/len(unit))

	var bodySB strings.Builder
	bodySB.Grow(largeNoticeLineCount * (len(segment) + 32))
	var jsonSB strings.Builder
	jsonSB.Grow(largeNoticeLineCount*(len(segment)+34) + 256)
	jsonSB.WriteString(`{"title":"` + title + `","markdown_body":"`)
	for i := range largeNoticeLineCount {
		idx := strconv.Itoa(i + 1)
		bodySB.WriteString("Line ")
		bodySB.WriteString(idx)
		bodySB.WriteString(": ")
		bodySB.WriteString(segment)
		bodySB.WriteByte('\n')

		jsonSB.WriteString("Line ")
		jsonSB.WriteString(idx)
		jsonSB.WriteString(": ")
		jsonSB.WriteString(segment)
		jsonSB.WriteString(`\n`)
	}
	jsonSB.WriteString(`","action_path":"` + actionPath + `","action_label":"` + actionLabel + `"}`)

	return large5MBNoticeFixture{
		rawJSON: []byte(jsonSB.String()),
		inboxPayload: public.SystemNoticeInboxPayload{
			Title: title,
			Body:  bodySB.String(),
		},
	}
}

func BenchmarkRenderEmailAuthOTP(b *testing.B) {
	r := mustBenchRenderer(b)
	payload := public.AuthOTPPayload{
		Code:         kcrypto.NewBearer("048291"),
		ValidMinutes: 10,
	}

	out, err := r.RenderEmail(i18n.LocaleEnUS, public.TemplateAuthOTPV1, payload, "https://app.example.com", "")
	if err != nil {
		b.Fatalf("RenderEmail warmup failed: %v", err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(out.HTMLBody) + len(out.TextBody)))
	for b.Loop() {
		out, err = r.RenderEmail(i18n.LocaleEnUS, public.TemplateAuthOTPV1, payload, "https://app.example.com", "")
		if err != nil {
			b.Fatalf("RenderEmail failed: %v", err)
		}
	}
	b.ReportMetric(float64(len(out.HTMLBody)), "html_bytes/op")
}

func BenchmarkRenderInboxNotice(b *testing.B) {
	r := mustBenchRenderer(b)
	payload := public.SystemNoticeInboxPayload{
		Title: "Scheduled Maintenance Completed",
		Body:  "All regional control-plane clusters finished rolling upgrades with zero downtime.",
	}

	loc, out, err := r.RenderInbox(i18n.LocaleEnUS, payload)
	if err != nil || loc != i18n.LocaleEnUS {
		b.Fatalf("RenderInbox warmup failed: loc=%q err=%v", loc, err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(out.Title) + len(out.TextBody)))
	for b.Loop() {
		loc, out, err = r.RenderInbox(i18n.LocaleEnUS, payload)
		if err != nil {
			b.Fatalf("RenderInbox failed: %v", err)
		}
	}
	if loc != i18n.LocaleEnUS {
		b.Fatalf("unexpected resolved locale %q", loc)
	}
	b.ReportMetric(float64(len(out.TextBody)), "body_bytes/op")
}

func BenchmarkRenderLargeOperationalNotice(b *testing.B) {
	r := mustBenchRenderer(b)
	payload := shared500LineOperationalPayload()

	// Warm up renderer + markdown pipeline on a small sample to exclude one-time caches without inflating setup time.
	if _, err := r.RenderEmail(
		i18n.LocaleEnUS,
		public.TemplateOperationalNoticeV1,
		public.OperationalNoticePayload{Title: "Warmup", MarkdownBody: "- warmup line\n", ActionPath: "/status"},
		"https://app.example.com",
		"",
	); err != nil {
		b.Fatalf("RenderEmail operational warmup failed: %v", err)
	}

	var out notifspi.RenderedTemplate
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(payload.MarkdownBody)))
	for b.Loop() {
		out, err = r.RenderEmail(
			i18n.LocaleEnUS,
			public.TemplateOperationalNoticeV1,
			payload,
			"https://app.example.com",
			"https://api.example.com/webhooks/v1/unsubscribe/bench",
		)
		if err != nil {
			b.Fatalf("RenderEmail large operational failed: %v", err)
		}
	}
	b.ReportMetric(float64(largeNoticeLineCount), "lines/op")
	b.ReportMetric(float64(len(out.HTMLBody)), "html_bytes/op")
}

func BenchmarkDecodeAndRenderLarge5MBNotice(b *testing.B) {
	r := mustBenchRenderer(b)
	fx := sharedLarge5MBNoticeFixture()

	// Warm up json/v2 type decoders and inbox template caches on a tiny sample.
	var err error
	if _, err = r.DecodeEmailPayload(public.TemplateOperationalNoticeV1, []byte(`{"title":"Warmup","markdown_body":"ok"}`)); err != nil {
		b.Fatalf("DecodeEmailPayload warmup failed: %v", err)
	}
	if _, _, err = r.RenderInbox(i18n.LocaleEnUS, public.SystemNoticeInboxPayload{Title: "Warmup", Body: "ok"}); err != nil {
		b.Fatalf("RenderInbox warmup failed: %v", err)
	}

	var decoded any
	var out notifspi.RenderedTemplate
	b.ReportAllocs()
	b.SetBytes(int64(len(fx.rawJSON)))
	for b.Loop() {
		decoded, err = r.DecodeEmailPayload(public.TemplateOperationalNoticeV1, fx.rawJSON)
		if err != nil {
			b.Fatalf("DecodeEmailPayload failed: %v", err)
		}
		_, out, err = r.RenderInbox(i18n.LocaleEnUS, fx.inboxPayload)
		if err != nil {
			b.Fatalf("RenderInbox failed: %v", err)
		}
	}
	if p, ok := decoded.(public.OperationalNoticePayload); !ok || len(p.MarkdownBody) != len(fx.inboxPayload.Body) {
		b.Fatalf("unexpected decoded payload: type=%T", decoded)
	}
	b.ReportMetric(float64(len(fx.rawJSON)), "payload_bytes/op")
	b.ReportMetric(float64(len(out.TextBody)), "rendered_bytes/op")
}

func TestTemplateRendererAllocBudget(t *testing.T) {
	// Ensure one-time renderer compilation and large fixture construction happen outside timed budget checks.
	_ = mustBenchRenderer(t)
	_ = shared500LineOperationalPayload()
	_ = sharedLarge5MBNoticeFixture()

	cases := []struct {
		name      string
		benchFn   func(*testing.B)
		iters     int
		maxAllocs int64
		maxBytes  int64
	}{
		{
			name:      "render_email_auth_otp",
			benchFn:   BenchmarkRenderEmailAuthOTP,
			iters:     benchSmallRenderRuns,
			maxAllocs: maxAuthOTPAllocs,
			maxBytes:  maxAuthOTPBytes,
		},
		{
			name:      "render_inbox_notice",
			benchFn:   BenchmarkRenderInboxNotice,
			iters:     benchSmallRenderRuns,
			maxAllocs: maxInboxNoticeAllocs,
			maxBytes:  maxInboxNoticeBytes,
		},
		{
			name:      "render_large_500line_operational_notice",
			benchFn:   BenchmarkRenderLargeOperationalNotice,
			iters:     benchLargeEmailRuns,
			maxAllocs: maxLargeOperationalAllocs,
			maxBytes:  maxLargeOperationalBytes,
		},
		{
			name:      "decode_and_render_large_5mb_notice",
			benchFn:   BenchmarkDecodeAndRenderLarge5MBNotice,
			iters:     benchLarge5MBNoticeRuns,
			maxAllocs: maxLarge5MBPayloadAllocs,
			maxBytes:  maxLarge5MBPayloadBytes,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runAllocBenchmark(t, tc.benchFn, tc.iters)
			allocs := res.AllocsPerOp()
			bytesPerOp := res.AllocedBytesPerOp()
			t.Logf("%s: %d allocs/op (budget <= %d), %d B/op (budget <= %d)", tc.name, allocs, tc.maxAllocs, bytesPerOp, tc.maxBytes)
			if allocs > tc.maxAllocs {
				t.Errorf("%s allocs/op = %d, exceeds budget %d", tc.name, allocs, tc.maxAllocs)
			}
			if bytesPerOp > tc.maxBytes {
				t.Errorf("%s B/op = %d, exceeds budget %d", tc.name, bytesPerOp, tc.maxBytes)
			}
		})
	}
}

func runAllocBenchmark(t *testing.T, benchFn func(*testing.B), iters int) testing.BenchmarkResult {
	t.Helper()

	prevProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prevProcs)

	btFlag := flag.Lookup("test.benchtime")
	if btFlag == nil {
		t.Fatal("missing test.benchtime flag")
	}
	prevBenchTime := btFlag.Value.String()
	if err := btFlag.Value.Set(strconv.Itoa(iters) + "x"); err != nil {
		t.Fatalf("set test.benchtime: %v", err)
	}
	defer func() {
		if err := btFlag.Value.Set(prevBenchTime); err != nil {
			t.Errorf("restore test.benchtime=%q: %v", prevBenchTime, err)
		}
	}()

	res := testing.Benchmark(benchFn)
	if res.N != iters {
		t.Fatalf("benchmark ran %d iterations, want %d", res.N, iters)
	}
	return res
}
