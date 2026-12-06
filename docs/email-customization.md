# Email & Localization Customization

Memoh ships with an embedded transactional notification engine supporting SMTP delivery, localized email and in-app inbox templates, runtime filesystem overrides, and RFC 8058 one-click unsubscribe.

## SMTP & Sender Stream Configuration

Configure outbound email under `notifications:` in your YAML file (or `MEMOH_NOTIFICATIONS__*` environment variables):

```yaml
notifications:
  provider: "smtp"
  app_name: "Memoh"
  support_email: "support@example.com"
  public_base_url: "https://api.example.com"     # backend webhook origin (RFC 8058 unsubscribe)
  frontend_base_url: "https://app.example.com"   # customer app origin (CTA buttons in emails)
  stream_senders:
    critical_auth: "Memoh Security <no-reply@auth.example.com>"
    transactional: "Memoh Service <service@notify.example.com>"
    operational_digest: "Memoh Updates <updates@notify.example.com>"
  smtp:
    host: "smtp.example.com"
    port: 587
    username: "memoh-mailer"
    # password via MEMOH_NOTIFICATIONS__SMTP__PASSWORD_FILE
    tls_policy: "mandatory" # none (dev only) | opportunistic | mandatory
    timeout: "10s"
```

- **Separate API & Frontend URLs**: `public_base_url` generates backend webhook URLs (`POST /webhooks/v1/unsubscribe/{token}`), while `frontend_base_url` generates interactive links (team invitations, login, waitlist approval). Keep both accurate when frontend and API run on distinct domains.
- **Isolated Delivery Queues**: Authentication OTPs and security alerts travel on `notifications_critical` (low-latency, strict expiration), separate from `notifications_default` (invitations and digests).
- **Pure-Go Template Compilation & Local Preview**: Built-in templates are compiled offline by `tools/emailcompile` with deterministic CSS inlining (`mise run email:gen` / `mise run email:check`) and localized via `kernel/i18n` JSON catalogs. Running `mise run dev` starts Mailpit on SMTP `127.0.0.1:11025` with a web inbox at `http://127.0.0.1:18025`; run `mise run email:audit` to send all built-in emails to Mailpit and verify `<90 KB` size and `caniemail` HTML compatibility scores.

## Customizing Email Templates at Runtime (`templates_override_dir`)

You can override any built-in email template or brand copy without recompiling `memoh-oss` by pointing `notifications.templates_override_dir` to a mounted directory:

```yaml
notifications:
  templates_override_dir: "/etc/memoh/email-overrides"
```

### Directory Layout

Place Go template files using the naming pattern `<locale>/<template_id>.{subject,html,txt}.tmpl`:

```text
/etc/memoh/email-overrides/
├── en-US/
│   ├── auth.otp.v1.subject.tmpl
│   ├── auth.otp.v1.html.tmpl
│   ├── auth.otp.v1.txt.tmpl
│   └── team.invited.v1.html.tmpl
└── fr-FR/
    ├── auth.otp.v1.subject.tmpl
    ├── auth.otp.v1.html.tmpl
    └── auth.otp.v1.txt.tmpl
```

Overrides are **granular**: any template file omitted from `templates_override_dir` falls back cleanly to the embedded default template.

### Built-In Email Template IDs

| Template ID | Stream | Purpose |
| --- | --- | --- |
| `auth.otp.v1` | `critical_auth` | Sign-in one-time verification code |
| `auth.email_change.v1` | `critical_auth` | Email address change verification & cancellation notice |
| `security.alert.v1` | `critical_auth` | Account security alerts (MFA, Passkey, OAuth link/unlink, email change) |
| `security.break_glass.v1` | `critical_auth` | Emergency Break-Glass login alert to recovery operators |
| `team.invited.v1` | `transactional` | Team membership invitation |
| `iam.waitlist_joined.v1` | `transactional` | Waitlist submission confirmation |
| `iam.waitlist_approved.v1` | `transactional` | Waitlist approval & sign-in invitation |
| `operational.notice.v1` | `operational_digest` | General operational digest notice (supports RFC 8058 unsubscribe) |

### Startup Fail-Fast Validation

On process boot, `memoh-oss` parses and smoke-renders every registered template across all configured locales:

- Missing template variables, invalid Go template syntax, or unknown template IDs fail startup immediately.
- Every rendered HTML body is validated against the **90 KB** anti-clipping limit (well below Gmail's 102 KB truncation threshold).
- Subject lines and header fields are sanitized against CRLF header injection.

## Adding New Locales

Memoh negotiates user and request locales using **BCP 47 / RFC 4647** matching across a 4-step waterfall:

1. Explicit request locale
2. Persisted user profile locale
3. Request `Accept-Language` header
4. Configured `i18n.default_locale` fallback (`en-US` by default)

Memoh ships with 4 built-in locales (`en-US`, `zh-CN`, `zh-HK`, `ja-JP`). To add another language (for example, `fr-FR`) or customize built-in locale strings:

1. Add the canonical BCP 47 tag to `i18n.supported_locales` in your configuration:

   ```yaml
   i18n:
     default_locale: "en-US"
     supported_locales: ["en-US", "zh-CN", "zh-HK", "ja-JP", "fr-FR"]
   ```

2. Point `notifications.locale_override_dir` to a directory containing localized JSON message bundles (`<locale_override_dir>/<bcp47>.json`), or provide template overrides under `notifications.templates_override_dir` (`<templates_override_dir>/<bcp47>/`) covering the built-in email and inbox template IDs.
3. Restart `memoh-oss` and verify startup smoke-rendering succeeds with zero template or missing-key errors.

## Unsubscribe & Zero-PII Suppression Hygiene

- Non-mandatory streams (`operational_digest`) automatically include `List-Unsubscribe` and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` headers (RFC 8058) signed with `notifications.unsubscribe_secret`.
- Suppression records (`HARD_BOUNCE`, `SPAM_COMPLAINT`, `UNSUBSCRIBE`) store irreversible keyed `HMAC-SHA256` digests derived from `notifications.suppression_pepper` rather than plaintext email addresses.
- Critical authentication and security emails (`critical_auth`) bypass opt-out `UNSUBSCRIBE` suppressions so users are never locked out of sign-in or security alerts.
