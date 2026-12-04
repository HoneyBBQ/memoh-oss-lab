package e2e_test

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	notificationsadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1/notificationsadminv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/e2e/harness"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var reListUnsubURL = regexp.MustCompile(`(?i)List-Unsubscribe:\s*<([^>]+)>`)

func TestNotificationsPostgres18RiverAndLoopbackSMTPIntegration(t *testing.T) {
	ctx := t.Context()

	stack := harness.Start(t)
	smtpHost, smtpPort, smtpMessages := harness.StartSMTP(t)
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(ctx, stack.Migrator); err != nil {
			t.Fatalf("RunMigrations failed: %v", err)
		}
	}

	cfg := stack.API
	cfg.Env = "test"
	cfg.Edge.AllowLocalPlainHTTP = true
	cfg.InternalRPC.SharedSecret = config.NewSecret(bootstrap.DevInternalRPCSharedSecret)
	cfg.IAM.OTPPepper = config.NewSecret("dev-otp-pepper-16chars-minimum")
	cfg.Notifications.Provider = notifications.ProviderSMTP
	cfg.Notifications.FrontendBaseURL = "http://localhost:3000"
	cfg.Notifications.SuppressionPepper = config.NewSecret("dev-suppression-pepper-32-chars!!")
	cfg.Notifications.UnsubscribeSecret = config.NewSecret("dev-unsubscribe-secret-32-chars!!")
	cfg.Notifications.JobPayloadEncryptionKey = config.NewSecret("dev-job-payload-encryption-key-32!!")
	cfg.Notifications.SMTP.Host = smtpHost
	cfg.Notifications.SMTP.Port = smtpPort
	cfg.Notifications.SMTP.TLSPolicy = notifications.SMTPTLSNone

	pools := stack.DB.OpenRolePools(t)
	pool := pools.App
	workerPool := pools.Worker
	adminROPool := pools.AdminRO
	adminRWPool := pools.AdminRW

	enqueuer, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatalf("NewEnqueuer(pool): %v", err)
	}
	workerEnqueuer, err := jobs.NewEnqueuer(workerPool)
	if err != nil {
		t.Fatalf("NewEnqueuer(workerPool): %v", err)
	}

	// Start HTTP servers first so we can point Notifications.PublicBaseURL to pubSrv.URL for live RFC 8058 POST verification!
	var pubHandler http.Handler
	pubSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pubHandler.ServeHTTP(w, r)
	}))
	pubSrv.Start()

	cfg.Notifications.PublicBaseURL = pubSrv.URL
	if valErr := cfg.Validate(); valErr != nil {
		t.Fatalf("cfg.Validate failed: %v", valErr)
	}

	asm, err := bootstrap.Assemble(cfg, bootstrap.InfraDeps{
		Pool:         pool,
		AdminROPool:  adminROPool,
		AdminRWPool:  adminRWPool,
		WorkerPool:   workerPool,
		SystemReader: workerPool,
		Enqueuer:     enqueuer,
	})
	if err != nil {
		t.Fatalf("bootstrap.Assemble: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })
	pubHandler = httpkit.EdgeMiddleware(
		asm.PublicRouter,
		cfg.Edge,
		bootstrap.NewPublicAuthenticator(cfg, asm.IAM.CredentialResolver()),
		nil,
	)

	adminEdge := httpkit.DefaultEdgeConfig()
	adminEdge.AllowLocalPlainHTTP = true
	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		asm.AdminRouter,
		adminEdge,
		bootstrap.NewAdminAuthenticator(cfg, asm.IAM.StaffSessionResolver()),
		nil,
	))
	adminSrv.Start()

	workerNotifCfg := cfg.Notifications
	workerAsm, err := bootstrap.AssembleWorkers(bootstrap.InfraDeps{
		Pool:          workerPool,
		WorkerPool:    workerPool,
		SystemReader:  workerPool,
		Enqueuer:      workerEnqueuer,
		Notifications: &workerNotifCfg,
	})
	if err != nil {
		t.Fatalf("bootstrap.AssembleWorkers: %v", err)
	}
	t.Cleanup(func() { _ = workerAsm.Close() })
	workerCfg := jobs.DefaultWorkerConfig()
	workerCfg.FetchPollInterval = 50 * time.Millisecond
	workerCfg.FetchCooldown = 25 * time.Millisecond
	workerCfg.DrainTimeout = 5 * time.Second
	workerClient, err := jobs.NewWorkerClient(workerPool, workerAsm.Registry, workerCfg)
	if err != nil {
		t.Fatalf("NewWorkerClient failed: %v", err)
	}
	if startErr := workerClient.Start(ctx); startErr != nil {
		t.Fatalf("workerClient.Start failed: %v", startErr)
	}
	t.Cleanup(func() { _ = workerClient.Stop(context.WithoutCancel(ctx)) })

	// -------------------------------------------------------------------------
	// EnqueueCritical (AuthOTPPayload) -> River -> Loopback SMTP
	// -------------------------------------------------------------------------
	const otpSecret = "048291"
	err = asm.Notifications.CriticalDispatcher().EnqueueCritical(ctx, notifpub.CriticalMessage{
		DedupKey:  "iam:otp:live_pg_1",
		ToEmail:   "Alice@Example.com",
		Locale:    notifpub.LocaleEnUS,
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
		Payload: notifpub.AuthOTPPayload{
			Code:         crypto.NewBearer(otpSecret),
			ValidMinutes: 10,
		},
	})
	if err != nil {
		t.Fatalf("EnqueueCritical failed: %v", err)
	}

	waitForRiverQueueCompleted(t, adminROPool, notifpub.CriticalQueue, 1)

	gotMails := smtpMessages()
	if len(gotMails) != 1 {
		t.Fatalf("expected 1 SMTP message after critical OTP, got %d", len(gotMails))
	}
	rawOTPMail := gotMails[0]
	if !strings.Contains(strings.ToLower(rawOTPMail), "multipart/alternative") || !strings.Contains(rawOTPMail, otpSecret) {
		t.Fatalf("expected multipart/alternative email containing OTP %q, got:\n%s", otpSecret, rawOTPMail)
	}
	if strings.Contains(strings.ToLower(rawOTPMail), "list-unsubscribe") {
		t.Fatalf("critical_auth OTP email MUST NOT contain List-Unsubscribe header:\n%s", rawOTPMail)
	}

	// Verify notif_deliveries stores ONLY masked recipient and 0 occurrences of plaintext OTP or raw email!
	var (
		gotStream, gotMasked, gotTpl, gotStatus, gotMeta string
		gotHMAC                                          []byte
	)
	err = adminROPool.RawPool().QueryRow(
		ctx,
		`SELECT stream, recipient_hmac, recipient_masked, template_id, template_meta::text, status
		   FROM notif_deliveries
		  LIMIT 1`,
	).Scan(&gotStream, &gotHMAC, &gotMasked, &gotTpl, &gotMeta, &gotStatus)
	if err != nil {
		t.Fatalf("query notif_deliveries failed: %v", err)
	}
	if gotStream != string(notifpub.StreamCriticalAuth) ||
		len(gotHMAC) != 32 ||
		gotMasked != "a***@example.com" ||
		gotTpl != notifpub.TemplateAuthOTPV1 ||
		gotStatus != string(notifpub.DeliverySent) {
		t.Fatalf("unexpected notif_deliveries row: stream=%q hmacLen=%d masked=%q tpl=%q status=%q",
			gotStream, len(gotHMAC), gotMasked, gotTpl, gotStatus)
	}

	var leakCount int
	err = adminROPool.RawPool().QueryRow(
		ctx,
		`SELECT count(*)
		   FROM notif_deliveries
		  WHERE recipient_masked ILIKE '%alice@example.com%'
		     OR template_meta::text LIKE '%' || $1 || '%'
		     OR provider_message_id LIKE '%' || $1 || '%'
		     OR error_code LIKE '%' || $1 || '%'`,
		otpSecret,
	).Scan(&leakCount)
	if err != nil {
		t.Fatalf("query PII/OTP leak check failed: %v", err)
	}
	if leakCount != 0 {
		t.Fatalf("expected 0 occurrences of plaintext email or OTP in notif_deliveries, got %d", leakCount)
	}

	// Verify river_job.args stores encrypted sealed payloads with 0 occurrences of plaintext email or OTP!
	var riverLeakCount int
	err = adminROPool.RawPool().QueryRow(
		ctx,
		`SELECT count(*)
		   FROM river_job
		  WHERE queue = $1
		    AND (args::text ILIKE '%alice@example.com%' OR args::text LIKE '%' || $2 || '%')`,
		notifpub.CriticalQueue,
		otpSecret,
	).Scan(&riverLeakCount)
	if err != nil {
		t.Fatalf("query river_job sealed payload leak check failed: %v", err)
	}
	if riverLeakCount != 0 {
		t.Fatalf("expected 0 occurrences of plaintext email or OTP in river_job.args, got %d", riverLeakCount)
	}

	// -------------------------------------------------------------------------
	// Expired CriticalMessage (ExpiresAt in the past) is dropped without SMTP I/O.
	// -------------------------------------------------------------------------
	const expiredOTP = "999888"
	err = asm.Notifications.CriticalDispatcher().EnqueueCritical(ctx, notifpub.CriticalMessage{
		DedupKey:  "iam:otp:expired_pg_2",
		ToEmail:   "alice@example.com",
		Locale:    notifpub.LocaleZhCN,
		ExpiresAt: time.Now().UTC().Add(-2 * time.Minute),
		Payload: notifpub.AuthOTPPayload{
			Code:         crypto.NewBearer(expiredOTP),
			ValidMinutes: 5,
		},
	})
	if err != nil {
		t.Fatalf("EnqueueCritical(expired) failed: %v", err)
	}

	waitForRiverQueueCompleted(t, adminROPool, notifpub.CriticalQueue, 2)
	if len(smtpMessages()) != 1 {
		t.Fatalf("expired CriticalMessage MUST NOT send SMTP email, got %d total SMTP messages", len(smtpMessages()))
	}

	// -------------------------------------------------------------------------
	// Atomic notif_cooldowns deduplicates 20 concurrent triggers to 1 winner.
	// -------------------------------------------------------------------------
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if cdErr := asm.Notifications.DefaultDispatcher().EnqueueDefault(ctx, notifpub.DefaultEmailMessage{
				DedupKey:    fmt.Sprintf("ops:cooldown:2026-12:%d", i),
				ToEmail:     "cooldown-check@acme.example.com",
				Locale:      notifpub.LocaleEnUS,
				Category:    notifpub.CategoryOperational,
				CooldownKey: "team:tm_demo:credit_80pct:2026-12",
				CooldownTTL: 10 * time.Minute,
				Payload: notifpub.OperationalNoticePayload{
					Title:        "Quota Notice",
					MarkdownBody: "Approaching threshold.",
					ActionPath:   "/settings/billing",
				},
			}); cdErr != nil {
				t.Errorf("EnqueueDefault cooldown error: %v", cdErr)
			}
		})
	}
	wg.Wait()
	waitForRiverQueueCompleted(t, adminROPool, notifpub.DefaultQueue, 20)
	if got := len(smtpMessages()); got != 2 {
		t.Fatalf("expected 1 SMTP winner out of 20 cooldown triggers (total 2), got %d", got)
	}

	// -------------------------------------------------------------------------
	// Operational email + RFC 8058 One-Click Unsubscribe + Inbox & Announcements RPCs
	// -------------------------------------------------------------------------
	pubIAM := harness.NewPublicClients(pubSrv.Client(), pubSrv.URL)
	carolRes := provisionTeamViaConnectRPC(t, pool, pubSrv.URL, pubIAM, "carol@acme.example.com", "Carol Acme", "acme-notif", "Acme Notif")
	carolUUID := carolRes.User.ID.UUID()
	teamUUID := carolRes.Team.ID.UUID()

	err = asm.Notifications.DefaultDispatcher().EnqueueDefault(ctx, notifpub.DefaultEmailMessage{
		DedupKey:        "ops:notice:carol:1",
		RecipientUserID: &carolUUID,
		ToEmail:         "carol@acme.example.com",
		Locale:          notifpub.LocaleEnUS,
		Category:        notifpub.CategoryOperational,
		Payload: notifpub.OperationalNoticePayload{
			Title:        "API Deprecation Window",
			MarkdownBody: "Please migrate to **new API endpoints** before `2027-01-15`.\n\n<script>evil()</script>",
			ActionPath:   "/settings/api-keys",
		},
	})
	if err != nil {
		t.Fatalf("EnqueueDefault failed: %v", err)
	}

	waitForRiverQueueCompleted(t, adminROPool, notifpub.DefaultQueue, 21)

	allMails := smtpMessages()
	if len(allMails) != 3 {
		t.Fatalf("expected 3 SMTP messages after operational notice, got %d", len(allMails))
	}
	opsMail := allMails[2]
	_, htmlSection, hasHTML := strings.Cut(opsMail, "Content-Type: text/html")
	if !hasHTML || strings.Contains(htmlSection, "<script>") {
		t.Fatalf("expected text/html part with raw <script> stripped:\n%s", opsMail)
	}
	if !strings.Contains(opsMail, "List-Unsubscribe-Post: List-Unsubscribe=One-Click") {
		t.Fatalf("missing List-Unsubscribe-Post header on operational email:\n%s", opsMail)
	}
	match := reListUnsubURL.FindStringSubmatch(opsMail)
	if len(match) < 2 {
		t.Fatalf("failed to extract List-Unsubscribe URL from operational email:\n%s", opsMail)
	}
	unsubURL := strings.TrimSpace(match[1])

	// Execute real RFC 8058 One-Click POST against PublicRouter EdgeMiddleware!
	unsubReq, err := http.NewRequestWithContext(ctx, http.MethodPost, unsubURL, strings.NewReader("List-Unsubscribe=One-Click"))
	if err != nil {
		t.Fatalf("build unsubscribe HTTP request: %v", err)
	}
	unsubReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unsubResp, err := pubSrv.Client().Do(unsubReq)
	if err != nil {
		t.Fatalf("POST unsubscribe failed: %v", err)
	}
	defer func() { _ = unsubResp.Body.Close() }()
	if unsubResp.StatusCode != http.StatusOK {
		t.Fatalf("POST unsubscribe status = %d, want 200", unsubResp.StatusCode)
	}
	var reply struct {
		Status string `json:"status"`
	}
	if decErr := json.UnmarshalRead(unsubResp.Body, &reply); decErr != nil || reply.Status != "accepted" {
		t.Fatalf("invalid unsubscribe reply: %+v (err=%v)", reply, decErr)
	}

	// Verify authenticated user unsubscribe updated ONLY notif_preferences (NEVER notif_suppressions)!
	var supCount int
	if scanErr := adminROPool.RawPool().QueryRow(ctx, `SELECT count(*) FROM notif_suppressions`).Scan(&supCount); scanErr != nil {
		t.Fatalf("query notif_suppressions failed: %v", scanErr)
	}
	if supCount != 0 {
		t.Fatalf("notif_suppressions count = %d, want 0 for authenticated account unsubscribe", supCount)
	}

	notifClient := notificationsv1connect.NewNotificationServiceClient(pubSrv.Client(), pubSrv.URL)
	prefsResp, err := notifClient.GetPreferences(ctx, customerRequest(carolRes.SessionCookie, pubSrv.URL, "", &notificationsv1.GetPreferencesRequest{}))
	if err != nil {
		t.Fatalf("NotificationService.GetPreferences failed: %v", err)
	}
	foundOpsDisabled := false
	for _, p := range prefsResp.Msg.GetItems() {
		if p.GetCategory() == string(notifpub.CategoryOperational) && !p.GetChannels()[string(notifpub.ChannelEmail)] {
			foundOpsDisabled = true
		}
	}
	if !foundOpsDisabled {
		t.Fatalf("expected OPERATIONAL email channel=false after RFC 8058 unsubscribe, got %+v", prefsResp.Msg.GetItems())
	}

	// Verify FORCE RLS blocks un-scoped role_app_tenant reads on notif_inbox_items and notif_preferences.
	var rlsLeakCount int
	if scanErr := pool.RawPool().QueryRow(ctx, `SELECT count(*) FROM notif_preferences`).Scan(&rlsLeakCount); scanErr != nil {
		t.Fatalf("unscoped role_app_tenant query on notif_preferences failed: %v", scanErr)
	}
	if rlsLeakCount != 0 {
		t.Fatalf("expected 0 rows from unscoped role_app_tenant query on notif_preferences under FORCE RLS, got %d", rlsLeakCount)
	}

	// Attempting to disable SECURITY via UpdatePreferences must return CodeInvalidArgument + CodeMandatoryCategory!
	badPrefReq := customerRequest(carolRes.SessionCookie, pubSrv.URL, "", &notificationsv1.UpdatePreferencesRequest{
		Patches: []*notificationsv1.PreferencePatch{
			{
				Category: string(notifpub.CategorySecurity),
				Channels: map[string]bool{
					string(notifpub.ChannelEmail): false,
					string(notifpub.ChannelInApp): false,
				},
			},
		},
	})
	_, badPrefErr := notifClient.UpdatePreferences(ctx, badPrefReq)
	if connect.CodeOf(badPrefErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on mandatory SECURITY preference patch, got %v", badPrefErr)
	}
	if ed, ok := rpckit.ExtractErrorDetail(badPrefErr); !ok || ed.GetCode() != notifpub.CodeMandatoryCategory {
		t.Fatalf("expected ErrorDetail %q, got %+v", notifpub.CodeMandatoryCategory, ed)
	}

	// Personal Inbox end-to-end check: CreateInboxItem -> GetUnreadCount -> MarkInboxItemRead.
	createdInbox, err := asm.Notifications.InAppWriter().CreateInboxItem(ctx, notifpub.CreateInboxItemInput{
		RecipientUserID: carolUUID,
		ScopeTeamID:     &teamUUID,
		Category:        notifpub.CategoryOperational,
		Severity:        notifpub.SeverityInfo,
		Title:           "Quota report ready",
		Body:            "Your monthly operational summary is ready.",
		ActionPath:      "/settings/usage",
	})
	if err != nil {
		t.Fatalf("CreateInboxItem failed: %v", err)
	}

	unreadResp, err := notifClient.GetUnreadCount(ctx, customerRequest(carolRes.SessionCookie, pubSrv.URL, "", &notificationsv1.GetUnreadCountRequest{}))
	if err != nil || unreadResp.Msg.GetUnreadCount() != 1 {
		t.Fatalf("GetUnreadCount = (%+v, %v), want 1", unreadResp, err)
	}

	markReq := customerRequest(carolRes.SessionCookie, pubSrv.URL, "", &notificationsv1.MarkInboxItemReadRequest{ItemId: createdInbox.ID.String()})
	if _, markErr := notifClient.MarkInboxItemRead(ctx, markReq); markErr != nil {
		t.Fatalf("MarkInboxItemRead failed: %v", markErr)
	}

	unreadAfter, err := notifClient.GetUnreadCount(ctx, customerRequest(carolRes.SessionCookie, pubSrv.URL, "", &notificationsv1.GetUnreadCountRequest{}))
	if err != nil || unreadAfter.Msg.GetUnreadCount() != 0 {
		t.Fatalf("GetUnreadCount after mark-read = (%+v, %v), want 0", unreadAfter, err)
	}

	// Staff Announcements end-to-end check: READONLY denied, OPS succeeds, Public ListActiveAnnouncements sees banner!
	adminNotifClient := notificationsadminv1connect.NewNotificationServiceClient(adminSrv.Client(), adminSrv.URL)
	annMsg := &notificationsadminv1.CreateAnnouncementRequest{
		Severity: string(notifpub.SeverityWarning),
		Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
			"zh-CN": {Title: "数据库维护通知", Body: "今晚 02:00 UTC 进行例行升级"},
			"en-US": {Title: "Scheduled Maintenance", Body: "Routine upgrade at 02:00 UTC tonight"},
		},
		ActionPath: "/status",
		StartsAt:   timestamppb.New(time.Now().UTC().Add(-5 * time.Minute)),
		EndsAt:     timestamppb.New(time.Now().UTC().Add(2 * time.Hour)),
		Reason:     "CHG-2026-1201 planned maintenance window",
	}

	readOnlyAuth := harness.IssueStaffSession(t, adminRWPool, "readonly-notif@memoh.test", "READONLY")
	roReq := connect.NewRequest(annMsg)
	roReq.Header().Set("Authorization", readOnlyAuth)
	if _, roErr := adminNotifClient.CreateAnnouncement(ctx, roReq); connect.CodeOf(roErr) != connect.CodePermissionDenied {
		t.Fatalf("expected READONLY staff role to be denied CreateAnnouncement, got %v", roErr)
	}

	opsAuth := harness.IssueStaffSession(t, adminRWPool, "ops-notif@memoh.test", "OPS")
	opsReq := connect.NewRequest(annMsg)
	opsReq.Header().Set("Authorization", opsAuth)
	if _, opsErr := adminNotifClient.CreateAnnouncement(ctx, opsReq); opsErr != nil {
		t.Fatalf("OPS CreateAnnouncement failed: %v", opsErr)
	}

	activeResp, err := notifClient.ListActiveAnnouncements(ctx, connect.NewRequest(&notificationsv1.ListActiveAnnouncementsRequest{}))
	if err != nil || len(activeResp.Msg.GetItems()) != 1 ||
		activeResp.Msg.GetItems()[0].GetTitle() != "Scheduled Maintenance" ||
		activeResp.Msg.GetItems()[0].GetResolvedLocale() != "en-US" {
		t.Fatalf("ListActiveAnnouncements = (%+v, %v), want 1 active banner in en-US", activeResp, err)
	}
	zhReq := connect.NewRequest(&notificationsv1.ListActiveAnnouncementsRequest{})
	zhReq.Header().Set("Accept-Language", "zh-CN")
	zhActiveResp, err := notifClient.ListActiveAnnouncements(ctx, zhReq)
	if err != nil || len(zhActiveResp.Msg.GetItems()) != 1 ||
		zhActiveResp.Msg.GetItems()[0].GetTitle() != "数据库维护通知" ||
		zhActiveResp.Msg.GetItems()[0].GetResolvedLocale() != "zh-CN" {
		t.Fatalf("ListActiveAnnouncements(zh-CN) = (%+v, %v), want 1 active banner in zh-CN", zhActiveResp, err)
	}
}

func waitForRiverQueueCompleted(t *testing.T, pool *db.Pool, queue string, wantAtLeast int) {
	t.Helper()
	ctx := t.Context()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var completed int
		if err := pool.RawPool().QueryRow(
			ctx,
			`SELECT count(*) FROM river_job WHERE queue = $1 AND state = 'completed'`,
			queue,
		).Scan(&completed); err != nil {
			t.Fatalf("query river_job (%s): %v", queue, err)
		}
		if completed >= wantAtLeast {
			return
		}
		if time.Now().After(deadline) {
			var states []string
			rows, _ := pool.RawPool().Query(ctx, `SELECT state || ':' || coalesce( array_to_string(errors, ';'), '') FROM river_job WHERE queue = $1`, queue)
			if rows != nil {
				for rows.Next() {
					var s string
					_ = rows.Scan(&s)
					states = append(states, s)
				}
				rows.Close()
			}
			t.Fatalf("timed out waiting for >=%d completed jobs on %s (got %d; states=%v)", wantAtLeast, queue, completed, states)
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatalf("context canceled waiting for river queue %s: %v", queue, ctx.Err())
		}
	}
}
