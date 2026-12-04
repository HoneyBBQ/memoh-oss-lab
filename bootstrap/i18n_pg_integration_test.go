package bootstrap_test

import (
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/bootstrap/iamtest"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	iamadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1"
	notificationsadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1/notificationsadminv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/kernel/flags"
)

var (
	zhOTPPattern      = regexp.MustCompile(`您的验证码为：([0-9]{6})`)
	zhHKOTPPattern    = regexp.MustCompile(`您的驗證碼為：([0-9]{6})`)
	enOTPPattern      = regexp.MustCompile(`Your verification code is: ([0-9]{6})`)
	zhWaitlistPattern = regexp.MustCompile(`(访问申请已通过)`)
	zhInvitePattern   = regexp.MustCompile(`(邀请您加入团队)`)
)

func TestI18nPostgres18RedisRiverSMTPIntegration(t *testing.T) {
	stack := iamtest.Start(t)
	host, port, smtp := iamtest.StartSMTP(t)
	stack.API.Notifications.SMTP.Host, stack.API.Notifications.SMTP.Port = host, port
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatal(err)
		}
	}
	deps := iamtest.OpenAPI(t, stack.API)
	modes := flags.NewStore(nil)
	deps.Flags = modes
	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatal(err)
	}
	servers := bootstrap.NewHTTPServers(stack.API, asm, nil)
	public := httptest.NewTestServer(t, servers.Public.Handler)
	public.StartTLS()
	admin := httptest.NewTestServer(t, servers.Admin.Handler)
	admin.StartTLS()
	iamtest.StartWorker(t, stack, bootstrap.AssembleWorkers)

	t.Run("anonymous_otp_accept_language_persists_user_locale_and_update_profile", func(t *testing.T) {
		browser := iamtest.NewBrowser(t, public)
		const email = "zh-user@example.com"
		before := len(smtp())
		otpReq := connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: email})
		otpReq.Header().Set("Origin", browser.Origin.String())
		otpReq.Header().Set("Accept-Language", "zh-TW,zh;q=0.9,en;q=0.8")
		sent, err := browser.SendEmailOTP(t.Context(), otpReq)
		challengeID := iamtest.Must(t, sent, err).GetChallengeId()
		code := iamtest.WaitMail(t, smtp, before, email, zhHKOTPPattern)

		login := iamtest.Complete(t, browser, &iamv1.VerifyEmailOTPRequest{
			Email:       email,
			ChallengeId: challengeID,
			Code:        code,
		})
		if login.GetUser().GetLocale() != "zh-HK" {
			t.Fatalf("expected persisted user locale zh-HK, got %q", login.GetUser().GetLocale())
		}

		meResp, err := browser.GetMe(t.Context(), connect.NewRequest(&iamv1.GetMeRequest{}))
		if iamtest.Must(t, meResp, err).GetUser().GetLocale() != "zh-HK" {
			t.Fatalf("expected GetMe locale zh-HK, got %q", meResp.Msg.GetUser().GetLocale())
		}

		badProfile := connect.NewRequest(&iamv1.UpdateMyProfileRequest{Locale: new("fr-FR")})
		badProfile.Header().Set("Origin", browser.Origin.String())
		_, badErr := browser.UpdateMyProfile(t.Context(), badProfile)
		iamtest.AssertCode(t, badErr, connect.CodeInvalidArgument, "")

		updReq := connect.NewRequest(&iamv1.UpdateMyProfileRequest{
			DisplayName: new("Alice Updated"),
			Locale:      new("en-US"),
		})
		updReq.Header().Set("Origin", browser.Origin.String())
		updResp, err := browser.UpdateMyProfile(t.Context(), updReq)
		updatedUser := iamtest.Must(t, updResp, err).GetUser()
		if updatedUser.GetDisplayName() != "Alice Updated" || updatedUser.GetLocale() != "en-US" {
			t.Fatalf("unexpected UpdateMyProfile user: %+v", updatedUser)
		}

		// Stored user locale (en-US) must win over Accept-Language (zh-CN) when req.locale is empty.
		beforeEN := len(smtp())
		nextOTP := connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: email})
		nextOTP.Header().Set("Origin", browser.Origin.String())
		nextOTP.Header().Set("Accept-Language", "zh-CN")
		nextResp, err := browser.SendEmailOTP(t.Context(), nextOTP)
		iamtest.Must(t, nextResp, err)
		iamtest.WaitMail(t, smtp, beforeEN, email, enOTPPattern)
	})

	t.Run("waitlist_captures_applicant_locale_across_staff_approval", func(t *testing.T) {
		modes.Replace([]flags.Rule{{Key: "iam.registration.mode", StringValue: new(string(iampub.AdmissionWaitlist))}})
		t.Cleanup(func() { modes.Replace(nil) })

		applicant := iamtest.NewBrowser(t, public)
		const email = "waitlist-applicant-zh@example.com"
		subReq := connect.NewRequest(&iamv1.SubmitWaitlistRequest{Email: email})
		subReq.Header().Set("Origin", applicant.Origin.String())
		subReq.Header().Set("Accept-Language", "zh-CN,zh;q=0.9")
		subResp, err := applicant.SubmitWaitlist(t.Context(), subReq)
		iamtest.Must(t, subResp, err)

		staffClient := iamtest.NewStaffClients(admin.Client(), admin.URL)
		staffHeader := iamtest.IssueStaffSession(t, deps.AdminRWPool, "ops-i18n-waitlist@memoh.test", "OPS")
		listReq := connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Statuses: []string{string(iampub.WaitlistWaiting)}, Reason: "verify applicant locale"})
		listReq.Header().Set("Authorization", staffHeader)
		listed, err := staffClient.ListWaitlistEntries(t.Context(), listReq)
		var entry *iamadminv1.WaitlistEntry
		for _, item := range iamtest.Must(t, listed, err).GetItems() {
			if item.GetEmail() == email {
				entry = item
				break
			}
		}
		if entry == nil || entry.GetLocale() != "zh-CN" {
			t.Fatalf("expected waitlist entry locale zh-CN for %s, got %+v", email, entry)
		}

		before := len(smtp())
		approveReq := connect.NewRequest(&iamadminv1.ApproveWaitlistEntryRequest{
			EntryId: entry.GetId(),
			Reason:  "Approve zh applicant from en-US staff browser",
		})
		approveReq.Header().Set("Authorization", staffHeader)
		approveReq.Header().Set("Accept-Language", "en-US")
		approvedResp, err := staffClient.ApproveWaitlistEntry(t.Context(), approveReq)
		if iamtest.Must(t, approvedResp, err).GetEntry().GetStatus() != string(iampub.WaitlistApproved) {
			t.Fatal("expected APPROVED waitlist status")
		}
		iamtest.WaitMail(t, smtp, before, email, zhWaitlistPattern)
	})

	t.Run("team_invitation_uses_registered_invitee_locale_and_inviter_fallback", func(t *testing.T) {
		modes.Replace(nil)
		// Invitee registered with zh-CN
		inviteeBrowser := iamtest.NewBrowser(t, public)
		const inviteeEmail = "registered-invitee-zh@example.com"
		beforeZh := len(smtp())
		reqZh := connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: inviteeEmail, Locale: "zh-CN"})
		reqZh.Header().Set("Origin", inviteeBrowser.Origin.String())
		sentZh, err := inviteeBrowser.SendEmailOTP(t.Context(), reqZh)
		codeZh := iamtest.WaitMail(t, smtp, beforeZh, inviteeEmail, zhOTPPattern)
		_ = iamtest.Complete(t, inviteeBrowser, &iamv1.VerifyEmailOTPRequest{
			Email:       inviteeEmail,
			ChallengeId: iamtest.Must(t, sentZh, err).GetChallengeId(),
			Code:        codeZh,
		})

		// Inviter registered with en-US creates team
		inviterBrowser := iamtest.NewBrowser(t, public)
		inviterLogin := iamtest.Login(t, inviterBrowser, smtp, "inviter-en@example.com", "")
		teamID := inviterLogin.GetActiveTeamId()

		// Inviting registered zh-CN user sends zh-CN email regardless of inviter locale or Accept-Language
		beforeInv1 := len(smtp())
		inv1Req := iamtest.TeamRequest(teamID, &iamv1.CreateTeamInvitationRequest{
			Email: inviteeEmail,
			Role:  string(iampub.RoleMember),
		})
		inv1Req.Header().Set("Origin", inviterBrowser.Origin.String())
		inv1Req.Header().Set("Accept-Language", "en-US")
		inv1Resp, err := inviterBrowser.CreateTeamInvitation(t.Context(), inv1Req)
		if iamtest.Must(t, inv1Resp, err).GetInvitation().GetId() == "" {
			t.Fatal("expected invitation id")
		}
		iamtest.WaitMail(t, smtp, beforeInv1, inviteeEmail, zhInvitePattern)

		// Unregistered invitee without req.locale or Accept-Language falls back to inviter's stored locale (zh-CN after update)
		updReq := connect.NewRequest(&iamv1.UpdateMyProfileRequest{Locale: new("zh-CN")})
		updReq.Header().Set("Origin", inviterBrowser.Origin.String())
		_, err = inviterBrowser.UpdateMyProfile(t.Context(), updReq)
		if err != nil {
			t.Fatalf("UpdateMyProfile inviter failed: %v", err)
		}

		const unknownEmail = "unregistered-invitee@example.com"
		beforeInv2 := len(smtp())
		inv2Req := iamtest.TeamRequest(teamID, &iamv1.CreateTeamInvitationRequest{
			Email: unknownEmail,
			Role:  string(iampub.RoleMember),
		})
		inv2Req.Header().Set("Origin", inviterBrowser.Origin.String())
		inv2Resp, err := inviterBrowser.CreateTeamInvitation(t.Context(), inv2Req)
		if iamtest.Must(t, inv2Resp, err).GetInvitation().GetId() == "" {
			t.Fatal("expected second invitation id")
		}
		iamtest.WaitMail(t, smtp, beforeInv2, unknownEmail, zhInvitePattern)
	})

	t.Run("announcements_resolve_caller_locale_and_fallback_to_default", func(t *testing.T) {
		adminNotif := notificationsadminv1connect.NewNotificationServiceClient(admin.Client(), admin.URL)
		pubNotif := notificationsv1connect.NewNotificationServiceClient(public.Client(), public.URL)
		auth := iamtest.IssueStaffSession(t, deps.AdminRWPool, "ops-i18n-announcements@memoh.test", "OPS")

		fullReq := connect.NewRequest(&notificationsadminv1.CreateAnnouncementRequest{
			Severity: string(notifpub.SeverityInfo),
			Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
				"en-US": {Title: "Region Upgrade", Body: "EN details"},
				"zh-CN": {Title: "区域升级通知", Body: "中文详情"},
			},
			StartsAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
			EndsAt:   timestamppb.New(time.Now().UTC().Add(time.Hour)),
			Reason:   "CHG-I18N-1",
		})
		fullReq.Header().Set("Authorization", auth)
		if _, err := adminNotif.CreateAnnouncement(t.Context(), fullReq); err != nil {
			t.Fatalf("CreateAnnouncement bilingual failed: %v", err)
		}

		enOnlyReq := connect.NewRequest(&notificationsadminv1.CreateAnnouncementRequest{
			Severity: string(notifpub.SeverityWarning),
			Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
				"en-US": {Title: "English Fallback Only", Body: "Only EN provided"},
			},
			StartsAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
			EndsAt:   timestamppb.New(time.Now().UTC().Add(time.Hour)),
			Reason:   "CHG-I18N-2",
		})
		enOnlyReq.Header().Set("Authorization", auth)
		if _, err := adminNotif.CreateAnnouncement(t.Context(), enOnlyReq); err != nil {
			t.Fatalf("CreateAnnouncement en-only failed: %v", err)
		}

		zhListReq := connect.NewRequest(&notificationsv1.ListActiveAnnouncementsRequest{})
		zhListReq.Header().Set("Accept-Language", "zh-CN")
		zhList, err := pubNotif.ListActiveAnnouncements(t.Context(), zhListReq)
		if err != nil || len(zhList.Msg.GetItems()) != 2 {
			t.Fatalf("ListActiveAnnouncements(zh-CN) = (%+v, %v), want 2 items", zhList, err)
		}
		gotByTitle := make(map[string]string, 2)
		for _, item := range zhList.Msg.GetItems() {
			gotByTitle[item.GetTitle()] = item.GetResolvedLocale()
		}
		if gotByTitle["区域升级通知"] != "zh-CN" || gotByTitle["English Fallback Only"] != "en-US" {
			t.Fatalf("unexpected resolved announcement locales for zh-CN caller: %v", gotByTitle)
		}
	})
}
