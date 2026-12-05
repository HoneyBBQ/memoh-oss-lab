package e2e_test

import (
	"regexp"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	notificationsadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1/notificationsadminv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/e2e/harness"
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
	app := harness.StartOSSApp(t, harness.WithSMTP(), harness.WithWorker())

	t.Run("anonymous_otp_accept_language_persists_user_locale_and_update_profile", func(t *testing.T) {
		browser := app.NewBrowser(t)
		const email = "zh-user@example.com"
		before := len(app.Mail())
		otpReq := harness.BrowserRequest(browser, &iamv1.SendEmailOTPRequest{Email: email})
		otpReq.Header().Set("Accept-Language", "zh-TW,zh;q=0.9,en;q=0.8")
		sent, err := browser.SendEmailOTP(t.Context(), otpReq)
		challengeID := harness.Must(t, sent, err).GetChallengeId()
		code := harness.WaitMail(t, app.Mail, before, email, zhHKOTPPattern)

		login := harness.Complete(t, browser, &iamv1.VerifyEmailOTPRequest{
			Email:       email,
			ChallengeId: challengeID,
			Code:        code,
		})
		if login.GetUser().GetLocale() != "zh-HK" {
			t.Fatalf("expected persisted user locale zh-HK, got %q", login.GetUser().GetLocale())
		}

		meResp, err := browser.GetMe(t.Context(), connect.NewRequest(&iamv1.GetMeRequest{}))
		if harness.Must(t, meResp, err).GetUser().GetLocale() != "zh-HK" {
			t.Fatalf("expected GetMe locale zh-HK, got %q", meResp.Msg.GetUser().GetLocale())
		}

		_, badErr := browser.UpdateMyProfile(t.Context(), harness.BrowserRequest(browser, &iamv1.UpdateMyProfileRequest{Locale: new("fr-FR")}))
		harness.AssertCode(t, badErr, connect.CodeInvalidArgument, "")

		updResp, err := browser.UpdateMyProfile(t.Context(), harness.BrowserRequest(browser, &iamv1.UpdateMyProfileRequest{
			DisplayName: new("Alice Updated"),
			Locale:      new("en-US"),
		}))
		updatedUser := harness.Must(t, updResp, err).GetUser()
		if updatedUser.GetDisplayName() != "Alice Updated" || updatedUser.GetLocale() != "en-US" {
			t.Fatalf("unexpected UpdateMyProfile user: %+v", updatedUser)
		}

		// Stored user locale (en-US) must win over Accept-Language (zh-CN) when req.locale is empty.
		beforeEN := len(app.Mail())
		nextOTP := harness.BrowserRequest(browser, &iamv1.SendEmailOTPRequest{Email: email})
		nextOTP.Header().Set("Accept-Language", "zh-CN")
		nextResp, err := browser.SendEmailOTP(t.Context(), nextOTP)
		harness.Must(t, nextResp, err)
		harness.WaitMail(t, app.Mail, beforeEN, email, enOTPPattern)
	})

	t.Run("waitlist_captures_applicant_locale_across_staff_approval", func(t *testing.T) {
		app.Flags.Replace([]flags.Rule{{Key: "iam.registration.mode", StringValue: new(string(iampub.AdmissionWaitlist))}})
		t.Cleanup(func() { app.Flags.Replace(nil) })

		applicant := app.NewBrowser(t)
		const email = "waitlist-applicant-zh@example.com"
		subReq := harness.BrowserRequest(applicant, &iamv1.SubmitWaitlistRequest{Email: email})
		subReq.Header().Set("Accept-Language", "zh-CN,zh;q=0.9")
		subResp, err := applicant.SubmitWaitlist(t.Context(), subReq)
		harness.Must(t, subResp, err)

		staffHeader := harness.IssueStaffSession(t, app.Deps.AdminRWPool, "ops-i18n-waitlist@memoh.test", "OPS")
		listed, err := app.Staff.ListWaitlistEntries(t.Context(), harness.StaffRequest(staffHeader, &iamadminv1.ListWaitlistEntriesRequest{
			Statuses: []string{string(iampub.WaitlistWaiting)},
			Reason:   "verify applicant locale",
		}))
		var entry *iamadminv1.WaitlistEntry
		for _, item := range harness.Must(t, listed, err).GetItems() {
			if item.GetEmail() == email {
				entry = item
				break
			}
		}
		if entry == nil || entry.GetLocale() != "zh-CN" {
			t.Fatalf("expected waitlist entry locale zh-CN for %s, got %+v", email, entry)
		}

		before := len(app.Mail())
		approveReq := harness.StaffRequest(staffHeader, &iamadminv1.ApproveWaitlistEntryRequest{
			EntryId: entry.GetId(),
			Reason:  "Approve zh applicant from en-US staff browser",
		})
		approveReq.Header().Set("Accept-Language", "en-US")
		approvedResp, err := app.Staff.ApproveWaitlistEntry(t.Context(), approveReq)
		if harness.Must(t, approvedResp, err).GetEntry().GetStatus() != string(iampub.WaitlistApproved) {
			t.Fatal("expected APPROVED waitlist status")
		}
		harness.WaitMail(t, app.Mail, before, email, zhWaitlistPattern)
	})

	t.Run("team_invitation_uses_registered_invitee_locale_and_inviter_fallback", func(t *testing.T) {
		app.Flags.Replace(nil)
		// Invitee registered with zh-CN
		inviteeBrowser := app.NewBrowser(t)
		const inviteeEmail = "registered-invitee-zh@example.com"
		beforeZh := len(app.Mail())
		sentZh, err := inviteeBrowser.SendEmailOTP(t.Context(), harness.BrowserRequest(inviteeBrowser, &iamv1.SendEmailOTPRequest{Email: inviteeEmail, Locale: "zh-CN"}))
		codeZh := harness.WaitMail(t, app.Mail, beforeZh, inviteeEmail, zhOTPPattern)
		_ = harness.Complete(t, inviteeBrowser, &iamv1.VerifyEmailOTPRequest{
			Email:       inviteeEmail,
			ChallengeId: harness.Must(t, sentZh, err).GetChallengeId(),
			Code:        codeZh,
		})

		// Inviter registered with en-US creates team
		inviterBrowser := app.NewBrowser(t)
		inviterLogin := harness.Login(t, inviterBrowser, app.Mail, "inviter-en@example.com", "")
		teamID := inviterLogin.GetActiveTeamId()

		// Inviting registered zh-CN user sends zh-CN email regardless of inviter locale or Accept-Language
		beforeInv1 := len(app.Mail())
		inv1Req := harness.BrowserTeamRequest(inviterBrowser, teamID, &iamv1.CreateTeamInvitationRequest{
			Email: inviteeEmail,
			Role:  string(iampub.RoleMember),
		})
		inv1Req.Header().Set("Accept-Language", "en-US")
		inv1Resp, err := inviterBrowser.CreateTeamInvitation(t.Context(), inv1Req)
		if harness.Must(t, inv1Resp, err).GetInvitation().GetId() == "" {
			t.Fatal("expected invitation id")
		}
		harness.WaitMail(t, app.Mail, beforeInv1, inviteeEmail, zhInvitePattern)

		// Unregistered invitee without req.locale or Accept-Language falls back to inviter's stored locale (zh-CN after update)
		_, err = inviterBrowser.UpdateMyProfile(t.Context(), harness.BrowserRequest(inviterBrowser, &iamv1.UpdateMyProfileRequest{Locale: new("zh-CN")}))
		if err != nil {
			t.Fatalf("UpdateMyProfile inviter failed: %v", err)
		}

		const unknownEmail = "unregistered-invitee@example.com"
		beforeInv2 := len(app.Mail())
		inv2Resp, err := inviterBrowser.CreateTeamInvitation(t.Context(), harness.BrowserTeamRequest(inviterBrowser, teamID, &iamv1.CreateTeamInvitationRequest{
			Email: unknownEmail,
			Role:  string(iampub.RoleMember),
		}))
		if harness.Must(t, inv2Resp, err).GetInvitation().GetId() == "" {
			t.Fatal("expected second invitation id")
		}
		harness.WaitMail(t, app.Mail, beforeInv2, unknownEmail, zhInvitePattern)
	})

	t.Run("announcements_resolve_caller_locale_and_fallback_to_default", func(t *testing.T) {
		adminNotif := notificationsadminv1connect.NewNotificationServiceClient(app.Admin.Client(), app.Admin.URL)
		pubNotif := notificationsv1connect.NewNotificationServiceClient(app.Public.Client(), app.Public.URL)
		auth := harness.IssueStaffSession(t, app.Deps.AdminRWPool, "ops-i18n-announcements@memoh.test", "OPS")

		if _, err := adminNotif.CreateAnnouncement(t.Context(), harness.StaffRequest(auth, &notificationsadminv1.CreateAnnouncementRequest{
			Severity: string(notifpub.SeverityInfo),
			Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
				"en-US": {Title: "Region Upgrade", Body: "EN details"},
				"zh-CN": {Title: "区域升级通知", Body: "中文详情"},
			},
			StartsAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
			EndsAt:   timestamppb.New(time.Now().UTC().Add(time.Hour)),
			Reason:   "CHG-I18N-1",
		})); err != nil {
			t.Fatalf("CreateAnnouncement bilingual failed: %v", err)
		}

		if _, err := adminNotif.CreateAnnouncement(t.Context(), harness.StaffRequest(auth, &notificationsadminv1.CreateAnnouncementRequest{
			Severity: string(notifpub.SeverityWarning),
			Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
				"en-US": {Title: "English Fallback Only", Body: "Only EN provided"},
			},
			StartsAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
			EndsAt:   timestamppb.New(time.Now().UTC().Add(time.Hour)),
			Reason:   "CHG-I18N-2",
		})); err != nil {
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
