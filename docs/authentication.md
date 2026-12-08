# Authentication & Access Control

Standalone `memoh-oss` works out of the box with zero SMTP server and zero external identity provider via optional built-in **Argon2id local passwords** and first-run Web Setup, while also supporting **WebAuthn Passkeys**, **TOTP MFA**, **Google / GitHub / Apple OAuth**, **generic customer OIDC** (Keycloak, Authelia, Pocket ID, Zitadel, and any standard OpenID Connect provider), **RFC 8628 CLI Device Authorization**, and optional host-injected **Email OTP** (`domains/iam/spi.OutboundMailer`).

For strictly passwordless or SSO-only deployments, set `iam.local_password.enabled: false` and enable generic customer OIDC (`iam.oauth.oidc`), social OAuth, or a host-injected `OutboundMailer`. Startup validation enforces a fail-fast **primary authentication invariant**: at least one primary registration/sign-in method (`local_password`, `email_otp`, or a customer OAuth/OIDC provider) must be enabled—Passkey-only configurations are rejected because a new deployment cannot register its first user with Passkeys alone.

## Capability Discovery (`SiteService/GetSiteMeta`)

Clients discover active authentication methods, tenancy topology, admission policy, and runtime features by calling `memoh.site.v1.SiteService/GetSiteMeta`. The response's `capabilities` (`SiteCapabilities`) accurately reflects live server configuration:

| Field | Values | Meaning |
| --- | --- | --- |
| `tenancy_mode` | `TENANCY_MODE_SINGLE` \| `TENANCY_MODE_MULTI` | Single shared default workspace (OSS default) vs. multi-tenant teams |
| `admission_mode` | `ADMISSION_MODE_OPEN` \| `ADMISSION_MODE_INVITE_ONLY` \| `ADMISSION_MODE_WAITLIST` | Active customer registration policy (`INVITE_ONLY` by default in `memoh-oss`; may be overridden at runtime via `memoh.iam.admin.v1.AuthService/UpdateAdmissionSettings`) |
| `needs_initial_setup` | `bool` | `true` on an uninitialized single-tenant instance awaiting its first owner; monotonically `false` once initialized (always `false` in `multi_tenant`) |
| `auth_methods` | `repeated string` | Active customer sign-in methods: `"password"`, `"email_otp"`, `"passkey"`, `"oauth_google"`, `"oauth_github"`, `"oauth_apple"`, `"oauth_oidc"` (never fabricates `"email_otp"` when no outbound mailer is configured) |
| `features` | `repeated string` | Sorted runtime feature tags contributed via `kernel/app.FeatureProvider`, including `iam.multi_team`, `iam.waitlist`, `iam.email_change`, `iam.invite_email` or `iam.invite_link`, `iam.totp`, `iam.passkey`, and `notifications.in_app` |

## Base URLs & Origin Trust Boundaries

Configure your canonical API and frontend origins before enabling external identity providers or Passkeys:

| Config Key | Example (Production HTTPS) | Purpose |
| --- | --- | --- |
| `iam.public_base_url` | `https://api.example.com` | Public API origin for customer OAuth/OIDC callbacks (and email-change cancellation links when a mailer is wired) |
| `iam.frontend_base_url` | `https://app.example.com` | Allowlisted customer frontend origin for post-login `303 See Other` redirects |
| `edge.trusted_origins` | `["https://app.example.com"]` | Trusted browser origins for credentialed CORS and cross-origin CSRF protection on `:18080` |
| `iam.admin_base_url` | `https://admin-api.example.com` | Optional `:18081` staff admin API origin (only required when `admin_http.enabled: true`) |
| `iam.admin_frontend_base_url` | `https://admin.example.com` | Optional `:18081` admin browser origin (only required when `admin_http.enabled: true`) |

## Built-In Local Password & First-Run Web Setup

In standalone `memoh-oss`, local password authentication is enabled by default so LAN/NAS HTTP and zero-SMTP deployments can onboard their first administrator in under a minute:

```yaml
iam:
  tenancy:
    mode: single_tenant
    single_tenant:
      default_team_name: "Workspace"
      default_team_slug: "workspace"
  admission_mode: INVITE_ONLY # INVITE_ONLY | OPEN | WAITLIST
  local_password:
    enabled: true
    min_length: 12 # minimum allowed: 8
    max_length: 128 # maximum allowed: 1024
```

- **First-Run Web Setup**: While `capabilities.needs_initial_setup` is `true`, the first user who registers via `AuthService/RegisterWithPassword` (or an enabled customer OAuth/OIDC provider) atomically bootstraps the default workspace as `OWNER` and records `public.iam_instance_state` under a PostgreSQL transaction advisory lock—concurrent setup races strictly produce one owner and one workspace.
- **Argon2id & Secret Isolation**: Passwords are hashed with Argon2id (OWASP baseline `m=64MiB, t=3, p=1`, 16-byte random salt, PHC string) and stored in an isolated `FORCE ROW LEVEL SECURITY` table (`public.iam_user_passwords`). Read-only and background database roles (`role_admin_ro`, `role_system_ro`, `role_worker`) receive column-level `SELECT (user_id, updated_at)` grants that physically exclude `password_hash`. Verification uses constant-time comparison plus a precomputed dummy hash on unknown accounts to prevent timing-based user enumeration.
- **Password Lifecycle & MFA Integration**:
  - `AuthService/LoginWithPassword` applies rate limiting, issues `__Host-memoh_sid` opaque sessions, and triggers the standard MFA challenge chain whenever the account has TOTP or a Passkey enrolled.
  - `AccountService/ChangePassword` requires either the current password (when one is set) or an active Step-Up window, and optionally revokes all other sessions (`revoke_other_sessions: true`).
  - `AccountService/GetMFAStatus` reports `has_password` alongside TOTP and Passkey status.
  - AAL1 password accounts without Passkey or TOTP can satisfy `AccountService/VerifyStepUp` with their local password so security operations never deadlock when no outbound mailer is configured.
- **Disabling Local Passwords**: Set `iam.local_password.enabled: false` (alongside OIDC, social OAuth, or a host-injected `OutboundMailer`). When disabled, `RegisterWithPassword`, `LoginWithPassword`, and `ChangePassword` fail cleanly with `iam.auth_method_disabled`.
- **Emergency Recovery**: Operators with host/container access can reset a user's password and revoke all active sessions via `memoh-oss reset-password` (see the [Self-Hosting Guide](self-hosting.md)).

## Team Invitations (`EMAIL` vs `MANUAL_LINK`)

In `single_tenant` mode (default), `iam.admission_mode: INVITE_ONLY` gates signups after initial owner setup; setting `iam.admission_mode: OPEN` automatically adds newly registered users to the default workspace as `MEMBER` without creating personal teams.

- **Without an Outbound Mailer (`MANUAL_LINK`)**: `TeamService/CreateTeamInvitation` and `TeamService/ResendTeamInvitation` store only the SHA-256 hash of the invitation token in PostgreSQL, skip email enqueueing, and return `delivery_mode = INVITATION_DELIVERY_MODE_MANUAL_LINK` along with a one-time relative `manual_invite_path` that the owner can copy and share out-of-band. `SiteCapabilities.features` advertises `"iam.invite_link"`.
- **With a Host-Injected `OutboundMailer` (`EMAIL`)**: Invitations enqueue transactional email atomically and return `delivery_mode = INVITATION_DELIVERY_MODE_EMAIL` with an empty `manual_invite_path`. `SiteCapabilities.features` advertises `"iam.invite_email"`.
- Invitees can redeem the token during `AuthService/RegisterWithPassword`, customer OAuth/OIDC sign-up, Email OTP sign-up, or via `TeamService/AcceptInvitation` when already signed in.

## Email OTP (Host-Injected `OutboundMailer`)

Email OTP is enabled automatically when a host composition injects a `domains/iam/spi.OutboundMailer` implementation (with `iam.otp_pepper` configured or derived from `security.secret_key`). When no outbound mailer is wired in standalone `memoh-oss`, `SiteService/GetSiteMeta` omits `"email_otp"` from `auth_methods`, `/auth/v1/email-change/cancel` is not mounted, and email-delivery flows fail closed with `iam.email_delivery_unavailable` rather than silently pretending mail was sent:

```yaml
iam:
  admission_mode: "OPEN" # OPEN | WAITLIST | INVITE_ONLY
  otp_ttl_minutes: 10
  otp_max_attempts: 5
  public_rate_limit_per_ip: 30
  public_rate_limit_per_email: 5
```

- OTP codes are HMAC-hashed with `iam.otp_pepper` and never persisted in plaintext or logged.
- `OutboundMailer.PrepareAuthOTP` returns a `kernel/jobs.BatchItem` enqueued atomically inside the IAM database transaction without coupling `domains/iam` to `domains/notifications`.

## Passkeys (WebAuthn) & TOTP MFA

Memoh enforces **unified strong-factor MFA**: once an account enrolls either a Passkey or a TOTP authenticator app, lower-assurance logins (local password, Email OTP, or OAuth/OIDC) require completing an MFA challenge before issuing a full session.

WebAuthn Passkeys are **disabled by default** in `memoh-oss` until you configure an HTTPS domain (`rp_id`, `rp_display_name`, and `rp_origins`), because the WebAuthn specification requires HTTPS (or `localhost`). TOTP MFA is always available (`iam.totp` in `SiteCapabilities.features`).

```yaml
iam:
  webauthn:
    rp_id: "example.com"
    rp_display_name: "Memoh"
    rp_origins:
      - "https://app.example.com"
  totp_issuer: "Memoh"
  # Provision iam.totp_encryption_key (32+ bytes) via MEMOH_IAM__TOTP_ENCRYPTION_KEY_FILE,
  # or omit it to derive a domain-separated key from security.secret_key via HKDF.
  step_up_window_minutes: 5
```

- **Step-Up Precedence**: Strong factors (`Passkey` / verified `TOTP`) are always required once enrolled—accounts with strong MFA can never downgrade Step-Up to password or Email OTP. Accounts without strong factors may complete Step-Up using their local password (when enabled) or Email OTP (when a mailer is wired).
- **TOTP Secrets**: Encrypted at rest with AES-256-GCM derived from `iam.totp_encryption_key` (or HKDF-derived from `security.secret_key`).
- **Recovery Codes**: One-time hashed backup codes can be generated and regenerated after step-up verification.
- **Last-Factor Protection**: Users cannot remove their final primary login factor while locked out; TOTP alone does not count as a standalone primary sign-in factor.

## Customer OAuth & Generic Customer OIDC

Standalone `memoh-oss` supports social OAuth providers (Google, GitHub, Apple) as well as a **generic customer OIDC** slot (`iam.oauth.oidc`) compatible with any standards-compliant OpenID Connect provider such as **Keycloak, Authelia, Pocket ID, or Zitadel**.

Register the exact callback URI and HTTP method in each identity provider console:

| Provider | Config Block | `auth_methods` Entry | Callback URI | Notes |
| --- | --- | --- | --- | --- |
| **Generic OIDC** | `iam.oauth.oidc` | `"oauth_oidc"` | `GET {public_base_url}/auth/v1/oauth/oidc/callback` | Standard OIDC discovery (`openid email profile`); works with Keycloak, Authelia, Pocket ID, Zitadel, etc. |
| **Google** | `iam.oauth.google` | `"oauth_google"` | `GET {public_base_url}/auth/v1/oauth/google/callback` | Standard OIDC (`openid email profile`) |
| **GitHub** | `iam.oauth.github` | `"oauth_github"` | `GET {public_base_url}/auth/v1/oauth/github/callback` | Requests `read:user` and `user:email` |
| **Apple** | `iam.oauth.apple` | `"oauth_apple"` | `POST {public_base_url}/auth/v1/oauth/apple/callback` | Requires HTTPS (`response_mode=form_post`) and PKCS#8 P-256 private key |

```yaml
iam:
  oauth:
    oidc:
      enabled: true
      issuer_url: "https://idp.example.com/realms/main"
      client_id: "memoh-web"
      # client_secret via MEMOH_IAM__OAUTH__OIDC__CLIENT_SECRET_FILE
      scopes: ["openid", "email", "profile"]
    google:
      enabled: true
      issuer_url: "https://accounts.google.com"
      client_id: "your-google-client-id"
      # client_secret via MEMOH_IAM__OAUTH__GOOGLE__CLIENT_SECRET_FILE
    github:
      enabled: true
      client_id: "your-github-client-id"
      # client_secret via MEMOH_IAM__OAUTH__GITHUB__CLIENT_SECRET_FILE
    apple:
      enabled: true
      client_id: "com.example.memoh.web"
      team_id: "YOURTEAMID"
      key_id: "YOURKEYID"
      # private_key_pem via MEMOH_IAM__OAUTH__APPLE__PRIVATE_KEY_PEM_FILE
```

- **Deferred Auto-Link Security**: When an OAuth/OIDC login matches an existing MFA-protected account, external identity linking is deferred until the user completes the MFA challenge, preventing pre-MFA account takeover.
- **Apple Cross-Site `form_post`**: Apple submits a cross-site `POST` callback bound to a `SameSite=None; Secure` ceremony cookie (`__Secure-memoh_oauth_ctx`), so HTTPS is mandatory. Final customer sessions always use strict `SameSite=Lax` (`__Host-memoh_sid`).

## Workforce Staff OIDC & GitOps Custom Roles (`:18081`, Opt-In)

The isolated `:18081` staff admin listener is **disabled by default** (`admin_http.enabled: false`) in standalone `memoh-oss`. Enable it (`admin_http.enabled: true`) only if you operate an external admin console and configure a standard workforce OpenID Connect provider (such as Keycloak, Okta, Zitadel, Pocket ID, Microsoft Entra ID, or Google Workspace OIDC):

1. Register an OIDC client in your identity provider with callback:

   ```text
   GET {admin_base_url}/admin/auth/v1/oidc/callback
   ```

2. Ensure the ID token includes verified email and group membership claims (configurable via `groups_claim`, defaulting to `groups`).
3. Map IdP groups to built-in staff roles (`SUPERADMIN`, `OPS`, `READONLY`) or declarative GitOps custom roles under `iam.staff_auth.custom_roles`:

```yaml
admin_http:
  enabled: true
  addr: ":18081"

iam:
  admin_base_url: "https://admin-api.example.com"
  admin_frontend_base_url: "https://admin.example.com"
  staff_auth:
    session_ttl_hours: 12
    custom_roles:
      - name: "IDENTITY_OPERATOR"
        priority: 40
        permissions:
          - "staff:read"
          - "staff:iam:write"
      - name: "COMPLIANCE_AUDITOR"
        priority: 20
        permissions:
          - "staff:read"
    oidc:
      enabled: true
      issuer_url: "https://idp.example.com/realms/workforce"
      client_id: "memoh-admin"
      # client_secret via MEMOH_IAM__STAFF_AUTH__OIDC__CLIENT_SECRET_FILE
      groups_claim: "groups"
      group_role_mapping:
        "platform-admins": "SUPERADMIN"
        "platform-ops": "OPS"
        "identity-team": "IDENTITY_OPERATOR"
        "auditors": "COMPLIANCE_AUDITOR"
        "engineering-ro": "READONLY"
```

- Users matching no mapped group are denied with `403 iam.staff_unmapped_group`.
- When a user belongs to multiple mapped groups, the role with the highest `priority` wins (`SUPERADMIN` = 100, `OPS` = 50, `READONLY` = 10, plus any configured `custom_roles`).
- **Local Testing with Mock OIDC**: `mise run dev` starts a local Dex OIDC provider at `http://127.0.0.1:18095/default` with pre-configured `memoh-staff-dev` and `memoh-customer-dev` clients (see [`deploy/dev/mock-oidc/config.template.yaml`](../deploy/dev/mock-oidc/config.template.yaml)).

## Offline Break-Glass Emergency Recovery (`:18081`)

When `admin_http.enabled: true`, you can also configure offline Break-Glass credentials for emergencies when your external workforce IdP is unavailable:

```yaml
iam:
  staff_auth:
    break_glass:
      enabled: true
      accounts:
        - email: "breakglass-primary@example.com"
          display_name: "Emergency Operator 1"
          token_sha256_hex: "<64-char-lowercase-sha256-hex-of-offline-token>"
```

- Store the raw emergency token offline (e.g., hardware vault); place **only** its SHA-256 hex digest in configuration.
- Use dedicated email addresses that do not collide with regular OIDC staff accounts.
- Every `BreakGlassLogin` requires a mandatory audit reason (10+ characters), is strictly rate-limited, issues a short-lived 1-hour session, persists an immutable `public.iam_auth_security_events` audit entry, and dispatches a break-glass alert to all configured Break-Glass addresses whenever `spi.OutboundMailer` is configured.

## Machine Credentials & CLI Device Authorization

### Personal Access Tokens (PATs) & Team API Keys

- **Personal Access Tokens (`mc_pat_live_*`)**: User-scoped credentials whose effective permissions on any team are always the intersection `TeamRolePermissions ∩ TokenScopes`. Default TTL is `iam.pat_default_ttl_days` (90 days, max 365).
- **Team API Keys (`mc_tk_live_*`)**: Team-scoped non-human credentials bound to a single team and explicit permission allowlist.
- **Rotation Grace Window**: Set `iam.pat_rotation_grace_minutes` (default `5`; set `0` for immediate cutover) to allow zero-downtime key rotation.
- **Headers**: Pass `Authorization: Bearer <token>` and, for team-scoped RPCs, `X-Memoh-Team-ID: <tm_...>` (optional in `single_tenant` mode, where omitting `X-Memoh-Team-ID` resolves to the default workspace under full `FORCE RLS` and membership verification).

### RFC 8628 CLI Device Authorization Flow

For headless CLIs without a local browser callback:

1. Call `memoh.iam.v1.AuthService/StartDeviceAuthorization` and show the returned `user_code` and verification URL (`{frontend_base_url}/device`).
2. Poll `memoh.iam.v1.AuthService/PollDeviceToken` at the returned `interval` (default `5s`).
3. Continue polling on `iam.device_authorization_pending`, add `+5s` to the interval on `429 iam.device_slow_down`, and stop immediately on `iam.device_access_denied` or expiration.
4. On user approval, `PollDeviceToken` returns the plaintext `mc_pat_live_*` token exactly once; store it in the OS keychain.
