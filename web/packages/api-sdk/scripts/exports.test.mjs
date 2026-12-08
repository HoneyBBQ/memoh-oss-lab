import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { create } from "@bufbuild/protobuf";
import * as customerSdk from "../node_modules/.cache/api-sdk-test/index.js";
import * as adminSdk from "../node_modules/.cache/api-sdk-test/admin.js";
import * as internalSdk from "../node_modules/.cache/api-sdk-test/internal.js";

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const genMemohDir = join(pkgRoot, "src", "gen", "memoh");

function walkGeneratedPbFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkGeneratedPbFiles(full));
    } else if (entry.name.endsWith("_pb.ts")) {
      out.push(full);
    }
  }
  return out.sort();
}

function parseGeneratedExports(filePath) {
  const src = readFileSync(filePath, "utf8");
  const runtime = [];
  const types = [];
  for (const line of src.split("\n")) {
    const match = line.match(/^export (const|type|enum) (\w+)/);
    if (!match || match[2].startsWith("file_")) {
      continue;
    }
    if (match[1] === "type") {
      types.push(match[2]);
    } else {
      runtime.push(match[2]);
    }
  }
  return { runtime, types };
}

test("customer barrel exposes only public/customer services and omits Admin/Internal/Template/legacy services", () => {
  assert.ok(customerSdk.SiteService?.method?.getSiteMeta);
  assert.ok(customerSdk.AuthService?.method?.sendEmailOTP);
  assert.ok(customerSdk.AuthService?.method?.registerWithPassword);
  assert.ok(customerSdk.AuthService?.method?.loginWithPassword);
  assert.ok(customerSdk.AuthService?.method?.pollDeviceToken);
  assert.ok(customerSdk.AccountService?.method?.getMe);
  assert.ok(customerSdk.AccountService?.method?.changePassword);
  assert.ok(customerSdk.AccountService?.method?.getPendingEmailChange);
  assert.ok(customerSdk.TeamService?.method?.getCurrentTeam);
  assert.ok(customerSdk.TeamService?.method?.updateTeam);
  assert.ok(customerSdk.TeamService?.method?.inspectInvitation);
  assert.ok(customerSdk.TeamService?.method?.declineInvitation);
  assert.ok(customerSdk.CredentialService?.method?.createTeamAPIKey);
  assert.ok(customerSdk.CredentialService?.method?.createPersonalAccessToken);
  assert.ok(customerSdk.NotificationService?.method?.getUnreadCount);
  assert.ok(customerSdk.NotificationService?.method?.listInboxItems);
  assert.ok(customerSdk.NotificationService?.method?.markInboxItemRead);
  assert.ok(customerSdk.NotificationService?.method?.markAllInboxRead);
  assert.ok(customerSdk.NotificationService?.method?.deleteInboxItem);
  assert.ok(customerSdk.NotificationService?.method?.getPreferences);
  assert.ok(customerSdk.NotificationService?.method?.updatePreferences);
  assert.ok(customerSdk.NotificationService?.method?.resetPreferences);
  assert.ok(customerSdk.UserSchema);
  assert.ok(customerSdk.PendingEmailChangeSchema);
  assert.ok(customerSdk.InvitationDeliveryMode);
  assert.ok(customerSdk.InvitationDeliveryModeSchema);
  assert.ok(customerSdk.RegisterWithPasswordRequestSchema);
  assert.ok(customerSdk.RegisterWithPasswordResponseSchema);
  assert.ok(customerSdk.LoginWithPasswordRequestSchema);
  assert.ok(customerSdk.LoginWithPasswordResponseSchema);
  assert.ok(customerSdk.ChangePasswordRequestSchema);
  assert.ok(customerSdk.ChangePasswordResponseSchema);
  assert.ok(customerSdk.InboxItemSchema);
  assert.ok(customerSdk.ChannelPreferenceSchema);
  assert.ok(customerSdk.CategoryPreferenceSchema);
  assert.ok(customerSdk.ChannelPreferencePatchSchema);
  assert.ok(customerSdk.Severity);
  assert.ok(customerSdk.ReadStateFilter);
  assert.ok(customerSdk.OptOutPolicy);
  assert.ok(customerSdk.SiteCapabilitiesSchema);
  assert.ok(customerSdk.TenancyMode);
  assert.ok(customerSdk.TenancyModeSchema);
  assert.ok(customerSdk.AdmissionMode);
  assert.ok(customerSdk.AdmissionModeSchema);

  // Verify open-core site capability enums, password/invitation schemas, and 4NF channel preference schemas.
  assert.equal(customerSdk.TenancyMode.UNSPECIFIED, 0);
  assert.equal(customerSdk.TenancyMode.SINGLE, 1);
  assert.equal(customerSdk.TenancyMode.MULTI, 2);
  assert.equal(customerSdk.AdmissionMode.UNSPECIFIED, 0);
  assert.equal(customerSdk.AdmissionMode.OPEN, 1);
  assert.equal(customerSdk.AdmissionMode.INVITE_ONLY, 2);
  assert.equal(customerSdk.AdmissionMode.WAITLIST, 3);
  assert.equal(customerSdk.InvitationDeliveryMode.UNSPECIFIED, 0);
  assert.equal(customerSdk.InvitationDeliveryMode.EMAIL, 1);
  assert.equal(customerSdk.InvitationDeliveryMode.MANUAL_LINK, 2);

  const caps = create(customerSdk.SiteCapabilitiesSchema, {
    features: ["iam", "notifications"],
    tenancyMode: customerSdk.TenancyMode.SINGLE,
    admissionMode: customerSdk.AdmissionMode.INVITE_ONLY,
    needsInitialSetup: true,
  });
  assert.deepEqual(caps.features, ["iam", "notifications"]);
  assert.equal(caps.tenancyMode, customerSdk.TenancyMode.SINGLE);
  assert.equal(caps.admissionMode, customerSdk.AdmissionMode.INVITE_ONLY);
  assert.equal(caps.needsInitialSetup, true);
  assert.equal("billingEnabled" in caps, false);

  const inviteResp = create(customerSdk.CreateTeamInvitationResponseSchema, {
    deliveryMode: customerSdk.InvitationDeliveryMode.MANUAL_LINK,
    manualInvitePath: "/invite?token=demo",
  });
  assert.equal(inviteResp.deliveryMode, customerSdk.InvitationDeliveryMode.MANUAL_LINK);
  assert.equal(inviteResp.manualInvitePath, "/invite?token=demo");

  const resendResp = create(customerSdk.ResendTeamInvitationResponseSchema, {
    deliveryMode: customerSdk.InvitationDeliveryMode.EMAIL,
    manualInvitePath: "",
  });
  assert.equal(resendResp.deliveryMode, customerSdk.InvitationDeliveryMode.EMAIL);
  assert.equal(resendResp.manualInvitePath, "");

  const regReq = create(customerSdk.RegisterWithPasswordRequestSchema, {
    email: "owner@example.test",
    password: "correct-horse-battery-staple",
    displayName: "Owner",
    inviteToken: "",
    locale: "en-US",
    teamDisplayName: "Workspace",
  });
  assert.equal(regReq.email, "owner@example.test");
  assert.equal(regReq.teamDisplayName, "Workspace");

  const regResp = create(customerSdk.RegisterWithPasswordResponseSchema, {
    outcome: customerSdk.OtpOutcome.AUTHENTICATED,
    activeTeamId: "team-1",
  });
  assert.equal(regResp.outcome, customerSdk.OtpOutcome.AUTHENTICATED);
  assert.equal(regResp.activeTeamId, "team-1");

  const loginReq = create(customerSdk.LoginWithPasswordRequestSchema, {
    email: "owner@example.test",
    password: "correct-horse-battery-staple",
  });
  assert.equal(loginReq.email, "owner@example.test");

  const loginResp = create(customerSdk.LoginWithPasswordResponseSchema, {
    outcome: customerSdk.OtpOutcome.MFA_REQUIRED,
    mfaTicket: "mfa-ticket-1",
    mfaMethods: ["totp", "passkey"],
  });
  assert.equal(loginResp.outcome, customerSdk.OtpOutcome.MFA_REQUIRED);
  assert.equal(loginResp.mfaTicket, "mfa-ticket-1");
  assert.deepEqual(loginResp.mfaMethods, ["totp", "passkey"]);

  const changePwdReq = create(customerSdk.ChangePasswordRequestSchema, {
    currentPassword: "old-password-value",
    newPassword: "new-password-value",
    revokeOtherSessions: true,
  });
  assert.equal(changePwdReq.currentPassword, "old-password-value");
  assert.equal(changePwdReq.newPassword, "new-password-value");
  assert.equal(changePwdReq.revokeOtherSessions, true);

  const initialPwdReq = create(customerSdk.ChangePasswordRequestSchema, {
    newPassword: "first-password-value",
    revokeOtherSessions: false,
  });
  assert.equal(initialPwdReq.currentPassword, undefined);

  const mfaStatus = create(customerSdk.GetMFAStatusResponseSchema, {
    totpEnabled: true,
    passkeyCount: 1,
    recoveryCodesRemaining: 8,
    hasPassword: true,
  });
  assert.equal(mfaStatus.hasPassword, true);

  const stepUpReq = create(customerSdk.VerifyStepUpRequestSchema, {
    challengeId: "chg-1",
    password: "correct-horse-battery-staple",
  });
  assert.equal(stepUpReq.password, "correct-horse-battery-staple");

  const pref = create(customerSdk.CategoryPreferenceSchema, {
    category: "security",
    optOutPolicy: customerSdk.OptOutPolicy.REQUIRED,
    channels: [
      create(customerSdk.ChannelPreferenceSchema, {
        channel: "in_app",
        enabled: true,
        defaultEnabled: true,
        inherited: true,
      }),
    ],
  });
  assert.equal(pref.category, "security");
  assert.equal(pref.optOutPolicy, customerSdk.OptOutPolicy.REQUIRED);
  assert.equal(pref.channels.length, 1);
  assert.equal(pref.channels[0].channel, "in_app");

  const togglePatch = create(customerSdk.ChannelPreferencePatchSchema, {
    category: "account",
    channel: "in_app",
    action: { case: "enabled", value: false },
  });
  assert.equal(togglePatch.action.case, "enabled");
  assert.equal(togglePatch.action.value, false);

  const resetPatch = create(customerSdk.ChannelPreferencePatchSchema, {
    category: "account",
    channel: "in_app",
    action: { case: "resetToDefault", value: true },
  });
  assert.equal(resetPatch.action.case, "resetToDefault");
  assert.equal(resetPatch.action.value, true);

  const exportedKeys = Object.keys(customerSdk);
  for (const forbidden of [
    "IAMService",
    "NotificationsService",
    "StaffService",
    "AuthzService",
    "AdminIAMService",
    "AdminAccountService",
    "AdminAuthService",
    "AdminStaffService",
    "AdminTeamService",
    "AdminNotificationService",
    "AdminNotificationsService",
    "InternalIAMService",
    "InternalCredentialService",
    "TemplateService",
    "AdminTemplateService",
    "StaffUserSchema",
    "AuthSecurityEventSchema",
    "WaitlistEntrySchema",
    "AnnouncementSchema",
    "LocalizedAnnouncementTextSchema",
    "NotificationPreferenceSchema",
    "PreferenceCategoryMetaSchema",
    "PreferencePatchSchema",
    "ListActiveAnnouncementsRequestSchema",
    "DismissAnnouncementRequestSchema",
    "DeliveryRecordSchema",
    "SuppressionSchema",
    "ResolveAccessRequestSchema",
    "ResolveAccessResponseSchema",
  ]) {
    assert.equal(forbidden in customerSdk, false, `customer barrel must not expose ${forbidden}`);
  }

  const exportedServices = exportedKeys.filter((k) => /Service$/.test(k)).sort();
  assert.deepEqual(exportedServices, [
    "AccountService",
    "AuthService",
    "CredentialService",
    "NotificationService",
    "SiteService",
    "TeamService",
  ]);
  assert.deepEqual(
    exportedServices.map((k) => customerSdk[k].typeName),
    [
      "memoh.iam.v1.AccountService",
      "memoh.iam.v1.AuthService",
      "memoh.iam.v1.CredentialService",
      "memoh.notifications.v1.NotificationService",
      "memoh.site.v1.SiteService",
      "memoh.iam.v1.TeamService",
    ],
  );

  // Strict message/schema plane isolation: zero .admin. or .authz. descriptors in customer barrel.
  const leakedSchemas = exportedKeys
    .filter((k) => /Schema$/.test(k))
    .filter((k) => /\.(admin|authz)\./.test(customerSdk[k]?.typeName ?? ""));
  assert.deepEqual(leakedSchemas, []);

  assert.equal(existsSync(join(pkgRoot, "src", "gen", "memoh", "template")), false);
  assert.equal(existsSync(join(pkgRoot, "src", "gen", "template")), false);
  assert.equal(existsSync(join(pkgRoot, "src", "gen", "memoh", "notifications", "admin")), false);
});

test("./admin subpath exposes clean Option 2A Admin IAM services without notification/customer/internal services", () => {
  assert.ok(adminSdk.AccountService?.method?.listUsers);
  assert.ok(adminSdk.AccountService?.method?.getUser);
  assert.ok(adminSdk.AccountService?.method?.suspendUser);
  assert.ok(adminSdk.AccountService?.method?.revokeUserSessions);
  assert.ok(adminSdk.AuthService?.method?.listWaitlistEntries);
  assert.ok(adminSdk.AuthService?.method?.approveWaitlistEntry);
  assert.ok(adminSdk.AuthService?.method?.getAdmissionSettings);
  assert.ok(adminSdk.AuthService?.method?.updateAdmissionSettings);
  assert.ok(adminSdk.AuthService?.method?.listAuthSecurityEvents);
  assert.ok(adminSdk.StaffService?.method?.getStaffMe);
  assert.ok(adminSdk.StaffService?.method?.listStaffUsers);
  assert.ok(adminSdk.StaffService?.method?.updateStaffUserStatus);
  assert.ok(adminSdk.TeamService?.method?.listTeams);
  assert.ok(adminSdk.TeamService?.method?.getTeam);
  assert.ok(adminSdk.TeamService?.method?.suspendTeam);
  assert.ok(adminSdk.GetStaffMeRequestSchema);
  assert.ok(adminSdk.ListUsersRequestSchema);
  assert.ok(adminSdk.ListTeamsRequestSchema);
  assert.ok(adminSdk.ListWaitlistEntriesRequestSchema);
  assert.ok(adminSdk.GetAdmissionSettingsRequestSchema);
  assert.ok(adminSdk.UpdateAdmissionSettingsRequestSchema);
  assert.ok(adminSdk.AdmissionSettingsSchema);
  assert.ok(adminSdk.AdmissionModeSchema);
  assert.equal(adminSdk.AdmissionModeSchema.typeName, "memoh.iam.admin.v1.AdmissionMode");
  assert.equal(customerSdk.AdmissionModeSchema.typeName, "memoh.site.v1.AdmissionMode");
  assert.ok(adminSdk.StaffUserSchema);
  assert.ok(adminSdk.WaitlistEntrySchema);
  assert.ok(adminSdk.AuthSecurityEventSchema);
  assert.ok(adminSdk.UserSchema);
  assert.ok(adminSdk.TeamSchema);

  for (const forbidden of [
    "SiteService",
    "CredentialService",
    "AuthzService",
    "IAMService",
    "NotificationService",
    "NotificationsService",
    "AdminIAMService",
    "AdminAccountService",
    "AdminAuthService",
    "AdminStaffService",
    "AdminTeamService",
    "AdminNotificationService",
    "AdminNotificationsService",
    "InternalIAMService",
    "InternalCredentialService",
    "GetMeRequestSchema",
    "SendEmailOTPRequestSchema",
    "RegisterWithPasswordRequestSchema",
    "LoginWithPasswordRequestSchema",
    "ChangePasswordRequestSchema",
    "TenancyModeSchema",
    "InvitationDeliveryModeSchema",
    "SessionSchema",
    "PasskeySchema",
    "TeamAPIKeySchema",
    "PersonalAccessTokenSchema",
    "InboxItemSchema",
    "AnnouncementSchema",
    "DeliveryRecordSchema",
    "SuppressionSchema",
    "ListAnnouncementsRequestSchema",
    "ResolveAccessRequestSchema",
  ]) {
    assert.equal(forbidden in adminSdk, false, `./admin must not expose ${forbidden}`);
  }

  const exportedServices = Object.keys(adminSdk).filter((k) => /Service$/.test(k)).sort();
  assert.deepEqual(exportedServices, [
    "AccountService",
    "AuthService",
    "StaffService",
    "TeamService",
  ]);
  assert.deepEqual(
    exportedServices.map((k) => adminSdk[k].typeName),
    [
      "memoh.iam.admin.v1.AccountService",
      "memoh.iam.admin.v1.AuthService",
      "memoh.iam.admin.v1.StaffService",
      "memoh.iam.admin.v1.TeamService",
    ],
  );
});

test("./internal subpath exposes AuthzService without customer/admin services", () => {
  assert.ok(internalSdk.AuthzService?.method?.resolveAccess);
  assert.equal(internalSdk.AuthzService.typeName, "memoh.iam.authz.v1.AuthzService");
  assert.ok(internalSdk.ResolveAccessRequestSchema);
  assert.ok(internalSdk.ResolveAccessResponseSchema);

  for (const forbidden of [
    "SiteService",
    "AuthService",
    "AccountService",
    "TeamService",
    "CredentialService",
    "StaffService",
    "NotificationService",
    "AdminIAMService",
    "AdminAccountService",
    "AdminAuthService",
    "AdminStaffService",
    "AdminTeamService",
    "AdminNotificationService",
    "InternalIAMService",
    "InternalCredentialService",
  ]) {
    assert.equal(forbidden in internalSdk, false, `./internal must not expose ${forbidden}`);
  }
  const exportedServices = Object.keys(internalSdk).filter((k) => /Service$/.test(k)).sort();
  assert.deepEqual(exportedServices, ["AuthzService"]);
});

test("100% export coverage across all generated memoh/* proto files by plane", () => {
  const indexSrc = readFileSync(join(pkgRoot, "src", "index.ts"), "utf8");
  const adminSrc = readFileSync(join(pkgRoot, "src", "admin.ts"), "utf8");
  const internalSrc = readFileSync(join(pkgRoot, "src", "internal.ts"), "utf8");

  const pbFiles = walkGeneratedPbFiles(genMemohDir);
  assert.ok(pbFiles.length > 0, "expected generated memoh/*_pb.ts files");

  for (const filePath of pbFiles) {
    const rel = relative(genMemohDir, filePath).replaceAll("\\", "/");
    if (rel === "common/v1/options_pb.ts") {
      continue;
    }

    const { runtime, types } = parseGeneratedExports(filePath);
    let targetBarrel;
    let targetSrc;
    let planeLabel;

    if (rel.includes("/admin/v1/")) {
      targetBarrel = adminSdk;
      targetSrc = adminSrc;
      planeLabel = "./admin";
    } else if (rel.includes("/authz/v1/")) {
      targetBarrel = internalSdk;
      targetSrc = internalSrc;
      planeLabel = "./internal";
    } else {
      targetBarrel = customerSdk;
      targetSrc = indexSrc;
      planeLabel = ".";
    }

    for (const sym of runtime) {
      assert.ok(
        sym in targetBarrel,
        `${planeLabel} missing runtime export ${sym} from memoh/${rel}`,
      );
    }
    for (const sym of types) {
      const alias = rel === "common/v1/errors_pb.ts" && sym === "FieldViolation"
        ? "type FieldViolation as ProtoFieldViolation"
        : `type ${sym}`;
      assert.ok(
        targetSrc.includes(alias),
        `${planeLabel} missing type export '${alias}' from memoh/${rel}`,
      );
    }
  }
});

test("OSS error-tracking source contains zero hardcoded Telegram bot path regexes", () => {
  const src = readFileSync(join(pkgRoot, "src", "error-tracking.ts"), "utf8");
  assert.equal(src.includes("BOT_PATH_PATTERN"), false);
  assert.equal(/\/bot\[/.test(src), false);
  assert.equal(/telegram/i.test(src), false);
});

test("package.json declares ., ./admin, and ./internal subpaths", () => {
  const pkg = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8"));
  assert.equal(pkg.exports["."], "./src/index.ts");
  assert.equal(pkg.exports["./admin"], "./src/admin.ts");
  assert.equal(pkg.exports["./internal"], "./src/internal.ts");
});
