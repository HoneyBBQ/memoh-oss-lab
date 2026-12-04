# Authentication & Access Control

Memoh is passwordless by default. Customer accounts authenticate via Email OTP, Passkeys (WebAuthn), or verified OAuth/OIDC providers, while workforce staff authenticate on the isolated `:18081` admin listener using generic OIDC or offline Break-Glass recovery.

## Base URLs & Origin Trust Boundaries

Before enabling external identity providers or Passkeys, configure your canonical API and frontend origins:

| Config Key | Example (Production) | Purpose |
| --- | --- | --- |
| `iam.public_base_url` | `https://api.example.com` | Public API origin for customer OAuth callbacks and emergency email-change cancellation links |
| `iam.frontend_base_url` | `https://app.example.com` | Allowlisted customer frontend origin for post-login `303 See Other` redirects |
| `edge.trusted_origins` | `["https://app.example.com"]` | Trusted browser origins for credentialed CORS and cross-origin CSRF protection on `:18080` |
| `iam.admin_base_url` | `https://admin-api.example.com` | Isolated `:18081` admin API origin for staff OIDC callbacks |
| `iam.admin_frontend_base_url` | `https://admin.example.com` | Sole allowlisted browser origin for `:18081` admin sessions |

## Email OTP (Passwordless Baseline)

Email OTP works out of the box once SMTP delivery and `iam.otp_pepper` are configured:

```yaml
iam:
  admission_mode: "OPEN" # OPEN | WAITLIST | INVITE_ONLY
  otp_ttl_minutes: 10
  otp_max_attempts: 5
  public_rate_limit_per_ip: 30
  public_rate_limit_per_email: 5
```

- OTP codes are HMAC-hashed with `iam.otp_pepper` and never persisted in plaintext or logged.
- Delivery uses the isolated `notifications_critical` queue with a strict expiration window.

## Passkeys (WebAuthn) & TOTP MFA

Memoh enforces **unified strong-factor MFA**: once an account enrolls either a Passkey or a TOTP authenticator app, lower-assurance logins (Email OTP or OAuth) require completing an MFA challenge before issuing a full session.

```yaml
iam:
  webauthn:
    rp_id: "example.com"
    rp_display_name: "Memoh"
    rp_origins:
      - "https://app.example.com"
  totp_issuer: "Memoh"
  # Provision iam.totp_encryption_key (32+ bytes) via MEMOH_IAM__TOTP_ENCRYPTION_KEY_FILE
  step_up_window_minutes: 5
```

- **TOTP Secrets**: Encrypted at rest with AES-256-GCM derived from `iam.totp_encryption_key`.
- **Recovery Codes**: One-time hashed backup codes can be generated and regenerated after step-up verification.
- **Last-Factor Protection**: Users cannot remove their final primary login factor while locked out; TOTP alone does not count as a standalone primary sign-in factor.

## Customer Social OAuth (Google, GitHub, Apple)

Register the exact callback URI and HTTP method in each external provider console:

| Provider | Config Block | Callback URI | Notes |
| --- | --- | --- | --- |
| **Google** | `iam.oauth.google` | `GET {public_base_url}/auth/v1/oauth/google/callback` | Standard OIDC (`openid email profile`) |
| **GitHub** | `iam.oauth.github` | `GET {public_base_url}/auth/v1/oauth/github/callback` | Requests `read:user` and `user:email` |
| **Apple** | `iam.oauth.apple` | `POST {public_base_url}/auth/v1/oauth/apple/callback` | Requires HTTPS (`response_mode=form_post`) and PKCS#8 P-256 private key |

```yaml
iam:
  oauth:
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

- **Deferred Auto-Link Security**: When an OAuth login matches an existing MFA-protected account, external identity linking is deferred until the user completes the MFA challenge, preventing pre-MFA account takeover.
- **Apple Cross-Site `form_post`**: Apple submits a cross-site `POST` callback bound to a `SameSite=None; Secure` ceremony cookie (`__Secure-memoh_oauth_ctx`), so HTTPS is mandatory. Final customer sessions always use strict `SameSite=Lax` (`__Host-memoh_sid`).

## Workforce Staff OIDC & GitOps Custom Roles (`:18081`)

Staff administration runs on `:18081` using any standard OpenID Connect provider (such as Keycloak, Okta, Zitadel, Pocket ID, Microsoft Entra ID, or Google Workspace OIDC).

1. Register an OIDC client in your identity provider with callback:

   ```text
   GET {admin_base_url}/admin/auth/v1/oidc/callback
   ```

2. Ensure the ID token includes verified email and group membership claims (configurable via `groups_claim`, defaulting to `groups`).
3. Map IdP groups to built-in staff roles (`SUPERADMIN`, `OPS`, `READONLY`) or declarative GitOps custom roles under `iam.staff_auth.custom_roles`:

```yaml
iam:
  staff_auth:
    session_ttl_hours: 12
    custom_roles:
      - name: "SUPPORT_AGENT"
        priority: 40
        permissions:
          - "staff:read"
          - "staff:notifications:write"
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
        "support-team": "SUPPORT_AGENT"
        "auditors": "COMPLIANCE_AUDITOR"
        "engineering-ro": "READONLY"
```

- Users matching no mapped group are denied with `403 iam.staff_unmapped_group`.
- When a user belongs to multiple mapped groups, the role with the highest `priority` wins (`SUPERADMIN` = 100, `OPS` = 50, `READONLY` = 10, plus any configured `custom_roles`).
- **Local Testing with Mock OIDC**: `mise run dev` starts a local Dex OIDC provider at `http://127.0.0.1:18095/default` with pre-configured `memoh-staff-dev` and `memoh-customer-dev` clients (see [`deploy/dev/mock-oidc/config.template.yaml`](../deploy/dev/mock-oidc/config.template.yaml)).

## Offline Break-Glass Emergency Recovery

Configure offline Break-Glass credentials for emergencies when your external workforce IdP is unavailable:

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
- Every `BreakGlassLogin` requires a mandatory audit reason (10+ characters), is strictly rate-limited, issues a short-lived 1-hour session, and fans out a high-priority `security.break_glass.v1` alert email to all configured Break-Glass addresses.

## Machine Credentials & CLI Device Authorization

### Personal Access Tokens (PATs) & Team API Keys

- **Personal Access Tokens (`mc_pat_live_*`)**: User-scoped credentials whose effective permissions on any team are always the intersection `TeamRolePermissions ∩ TokenScopes`. Default TTL is `iam.pat_default_ttl_days` (90 days, max 365).
- **Team API Keys (`mc_tk_live_*`)**: Team-scoped non-human credentials bound to a single team and explicit permission allowlist.
- **Rotation Grace Window**: Set `iam.pat_rotation_grace_minutes` (default `5`; set `0` for immediate cutover) to allow zero-downtime key rotation.
- **Headers**: Pass `Authorization: Bearer <token>` and, for team-scoped RPCs, `X-Memoh-Team-ID: <tm_...>`.

### RFC 8628 CLI Device Authorization Flow

For headless CLIs without a local browser callback:

1. Call `memoh.iam.v1.AuthService/StartDeviceAuthorization` and show the returned `user_code` and verification URL (`{frontend_base_url}/device`).
2. Poll `memoh.iam.v1.AuthService/PollDeviceToken` at the returned `interval` (default `5s`).
3. Continue polling on `iam.device_authorization_pending`, add `+5s` to the interval on `429 iam.device_slow_down`, and stop immediately on `iam.device_access_denied` or expiration.
4. On user approval, `PollDeviceToken` returns the plaintext `mc_pat_live_*` token exactly once; store it in the OS keychain.
