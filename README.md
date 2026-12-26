# NEXUS AUTH

**Your Identity. Your Security. Your Control.**

NEXUS AUTH is a full-stack, enterprise-grade authentication and identity management platform evolved from the original *Awesome Login* static HTML/CSS form into a production-structured Node.js, Express, and SQLite web application.

It pairs a dark glassmorphic interface with server-side session isolation, adaptive password hashing, CSRF protection, sliding-window rate limiting, RFC 6238 TOTP two-factor authentication, active device session management, and a chronological security audit trail.

---

## Screenshots & Interface Walkthrough

### 1. Sign In & Two-Factor Challenge (`/login`)

![NEXUS AUTH Login Screen](docs/screenshots/login.jpg)

- **Split-screen desktop layout**: Authentication form on the left paired with an animated concentric orbital security visual on the right; collapses cleanly into a single-column experience on tablet and mobile viewports.
- **Form controls & feedback**: Accessible email and password inputs, animated show/hide password toggle, inline field validation, **Keep me signed in for 30 days** toggle, **Forgot password?** link, and loading states.
- **Conditional OAuth**: Google and GitHub sign-in buttons render automatically only when valid provider credentials are configured on the server.
- **Seamless 2FA step**: Accounts with TOTP enabled transition inline to a 6-digit authenticator or single-use backup recovery code challenge before issuing a session cookie.

---

### 2. Registration & Password Policy (`/register`)

![NEXUS AUTH Registration Screen](docs/screenshots/register.jpg)

- **Real-time validation**: Validates full name, email format, password complexity, confirmation match, and Terms of Service acceptance before submission.
- **Live password strength meter**: 4-segment indicator (`Weak`, `Fair`, `Strong`, `Very Strong`) paired with a 5-point requirements checklist (8+ characters, uppercase, lowercase, numeric digit, and special symbol).
- **Duplicate detection**: Enforces unique normalized email addresses on the server (`409 Conflict`) and automatically initializes a verified session and email verification token upon registration.

---

### 3. User Dashboard Overview (`/dashboard`)

![NEXUS AUTH Dashboard Overview](docs/screenshots/dashboard-overview.jpg)

- **Workspace shell**: Persistent sidebar navigation (**Overview**, **Profile**, **Security**, **Sessions**, **API Tokens**, **Activity**, **Settings**) with responsive slide-out mobile drawer, contextual top breadcrumb bar, and a `Ctrl+K` / `Cmd+K` **Command Palette** for instant navigation and quick actions.
- **Live identity metrics**: Displays account status, email verification state, active device session count, active API token count, two-factor protection status, and stored password health score.
- **Identity & session summaries**: Shows registration date, last login timestamp, account ID, currently active browsers/devices, and recent chronological security events.

---

### 4. Security Center (`/security`)

![NEXUS AUTH Security Center](docs/screenshots/security-center.jpg)

- **Password management**: Verifies current password, enforces complexity rules on the new password, updates the stored strength score, and revokes all other active sessions.
- **Two-Factor Authentication (TOTP)**: Generates an RFC 6238 base32 secret and `otpauth://` provisioning URI, confirms activation with a live 6-digit code, issues 8 single-use backup recovery codes, and supports password + TOTP verification to disable.
- **Session & login history**: Lists every active browser/OS session with confirmation dialogs before revoking individual devices or signing out all other sessions, plus a dedicated login and security history table.

---

## Complete Feature Breakdown

| Module | Routes / Views | Capabilities |
|---|---|---|
| **Authentication** | `/login`, `/register`, `/forgot-password`, `/reset-password`, `/verify-email` | Sign in with password or WebAuthn passkey (Face ID, Touch ID, Windows Hello, security key), sign up, password recovery (non-enumerating), single-use 15m password reset tokens, email verification, optional Google & GitHub OAuth 2.0 |
| **Dashboard Overview** | `/dashboard` | Welcome summary, 4 security/account metric cards (including passkey & TOTP status), identity metadata with one-click Account ID copy, active session preview, recent activity preview |
| **Profile Management** | `/profile` | Edit display name, initiate email change with pending-verification lock until verified, resend verification link, select geometric monogram presets or upload & resize custom image avatars |
| **Security Center** | `/security` | WebAuthn passkey registration/rename/removal, password rotation & strength tracking, real RFC 6238 TOTP 2FA with server-generated scannable QR code, copyable secret/URI, 8 backup codes with copy/download actions & remaining count, session revocation, login history |
| **Session Control** | `/dashboard/sessions` | Inspect parsed device/OS, IP address, sign-in time, and expiry; revoke individual sessions or sign out all other sessions |
| **API Tokens** | `/dashboard/tokens` | Mint scoped personal Bearer tokens (`nx_pat_...`) with 6 granular permissions, selectable expiry (`7`/`30`/`90`/`365` days or never), one-time reveal with copy & `curl` snippet, `last_used_at`/`last_used_ip` tracking, instant revocation, and deletion |
| **Command Palette** | `Ctrl+K` / `Cmd+K` (authenticated workspace) | Keyboard-accessible quick jumper to switch dashboard views, open token creation, copy account ID, export CSV/JSON, or sign out |
| **Activity Audit Log** | `/dashboard/activity` | Live search + category filter (`All events`, `Sign-ins`, `Security`, `Account`) with match counter and formula-safe CSV export |
| **Account Settings** | `/dashboard/settings` | Persisted notification preferences, reduced-motion toggle, portable JSON account data export, and verified permanent account deletion |

---

## Design System

NEXUS AUTH implements a **Cyberpunk Luxury** visual palette built for clarity, high contrast, and low visual fatigue:

- **Backgrounds & Surfaces**: `#080B14` (primary canvas), `#101625` (secondary shell), `#151D30` (glassmorphic surface with 1px hairline `rgba(148, 163, 184, 0.14)` borders)
- **Accents & Semantics**: `#8B5CF6` (primary action accent), `#22D3EE` (secondary highlight & focus accent), `#10B981` (success), `#F43F5E` (error), `#F8FAFC` (primary text), `#94A3B8` (secondary text)
- **Typography**: `Plus Jakarta Sans` (display headings), `DM Sans` (body & form controls), `JetBrains Mono` (tabular numerals, timestamps, IP addresses, recovery codes, and TOTP secrets)
- **Accessibility & Responsiveness**: Semantic `<label>` bindings, keyboard navigation, `focus-visible` rings, `prefers-reduced-motion` support, and fluid breakpoints from `1440px+` desktops down to `375px` mobile screens with zero horizontal overflow.

---

## Architecture & Tech Stack

- **Runtime & Framework**: Node.js 22 + Express 5 (`src/app.js`, `server.js`)
- **Database**: SQLite via Node's built-in `node:sqlite` (`DatabaseSync`) configured with `WAL` journal mode, `foreign_keys = ON`, and `busy_timeout = 5000`
- **Frontend**: Vanilla HTML5, modular CSS (`style.css`, `dashboard.css`, `responsive.css`), and ES Module JavaScript (`app.js`, `auth.js`, `commandPalette.js`, `dashboard.js`, `api.js`, `ui.js`, `validation.js`, `webauthn.js`)
- **Passkeys & WebAuthn**: `@simplewebauthn/server` for standards-compliant FIDO2 attestation/assertion verification paired with the native browser `navigator.credentials` API
- **QR Code Generation**: Server-side `qrcode` PNG data URL rendering so TOTP secrets never leave the server to third-party services
- **Email Delivery**: `nodemailer` SMTP transport with a safe development console fallback when SMTP variables are unset

### Project Structure

```text
.
├── docs/
│   └── screenshots/
│       ├── dashboard-overview.jpg
│       ├── login.jpg
│       ├── register.jpg
│       └── security-center.jpg
├── public/
│   ├── index.html
│   ├── css/
│   │   ├── style.css
│   │   ├── dashboard.css
│   │   └── responsive.css
│   └── js/
│       ├── api.js
│       ├── app.js
│       ├── auth.js
│       ├── commandPalette.js
│       ├── dashboard.js
│       ├── ui.js
│       ├── validation.js
│       └── webauthn.js
├── src/
│   ├── app.js
│   ├── config/env.js
│   ├── controllers/
│   │   ├── authController.js
│   │   └── userController.js
│   ├── database/
│   │   ├── db.js
│   │   └── schema.js
│   ├── middleware/
│   │   ├── authMiddleware.js
│   │   ├── csrfMiddleware.js
│   │   ├── errorMiddleware.js
│   │   ├── rateLimitMiddleware.js
│   │   └── securityHeaders.js
│   ├── routes/
│   │   ├── authRoutes.js
│   │   └── userRoutes.js
│   ├── services/
│   │   ├── authService.js
│   │   ├── emailService.js
│   │   ├── oauthService.js
│   │   ├── passkeyService.js
│   │   ├── tokenService.js
│   │   └── userService.js
│   └── utils/
│       ├── crypto.js
│       ├── export.js
│       ├── totp.js
│       ├── userAgent.js
│       └── validation.js
├── tests/
│   ├── auth.test.js
│   ├── passkeys.test.js
│   ├── tokens.test.js
│   └── validation.test.js
├── .env.example
├── .gitignore
├── metadata.json
├── package.json
└── server.js
```

---

## Security Model

1. **Password Storage**: Passwords are hashed server-side using `bcryptjs` (default cost factor `12`, configurable via `BCRYPT_ROUNDS`). Plaintext passwords are never stored or logged, and login executes a constant-path dummy hash comparison when an email does not exist.
2. **HTTP-Only Session Cookies & Token Digests**: Session tokens are 32-byte cryptographically random values transmitted exclusively via `HttpOnly` cookies (`SameSite=None; Secure; Partitioned` over HTTPS/production; `SameSite=Lax` on local HTTP). Only the SHA-256 hash of each token is stored in SQLite.
3. **CSRF Protection**: State-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`) verify both a timing-safe `X-CSRF-Token` double-submit header against the `nexus_csrf` cookie and an `Origin` host match.
4. **Rate Limiting & Brute-Force Lockouts**: Authentication and recovery endpoints enforce sliding-window IP rate limits (`429 Too Many Requests` + `Retry-After`) alongside per-account temporary lockouts (`423 Locked` for 15 minutes after 5 consecutive failed logins).
5. **Non-Enumerating Recovery & Single-Use Tokens**: `POST /api/auth/forgot-password` always returns a neutral confirmation message regardless of whether the email exists, never exposes reset tokens in HTTP responses, expires reset tokens after 15 minutes, invalidates prior tokens, and revokes all active sessions upon password reset.
6. **Parameterized Queries & Safe Rendering**: All SQLite statements use `?` parameter binding, and the frontend builds dynamic content with `textContent` and DOM element builders rather than raw HTML string interpolation.
7. **HTTP Security Headers**: Enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy`.
8. **Scoped Personal API Tokens**: Bearer tokens (`nx_pat_...`) are stored exclusively as SHA-256 hashes, shown once at creation, enforce least-privilege per-route scopes, never fall back to session cookies when an `Authorization` header is invalid, and are blocked from sensitive session-only mutations (password changes, 2FA, passkeys, token management, and account deletion).

---

## Database Schema

Initialized automatically in `src/database/schema.js`:

- **`users`**: Account identity, normalized unique email, `pending_email`, bcrypt `password_hash`, password strength score, avatar settings, `email_verified`, TOTP `two_factor_secret` & hashed backup codes, OAuth linkage, notification preferences, lockout counters, and timestamps.
- **`sessions`**: Active and revoked device sessions (`token_hash`, `remember_me`, `ip_address`, `user_agent`, `device_label`, `expires_at`, `last_active_at`, `revoked_at`).
- **`password_reset_tokens`**: Single-use hashed recovery tokens with 15-minute expiration and `used_at` tracking.
- **`email_verification_tokens`**: Single-use hashed verification tokens bound to `target_email` with 24-hour expiration.
- **`two_factor_challenges`**: Short-lived (5-minute) single-use login challenge tokens issued between password verification and 2FA completion.
- **`webauthn_credentials`**: Registered passkey public keys (`credential_id`, COSE `public_key`, signature `counter`, `device_type`, `backed_up`, `transports_json`, `name`, `last_used_at`).
- **`webauthn_challenges`**: Short-lived (5-minute) single-use challenges bound to the initiating `rp_id`, `origin`, and hashed flow token.
- **`api_tokens`**: Personal Bearer tokens (`name`, `token_prefix`, unique SHA-256 `token_hash`, `scopes_json`, `expires_at`, `last_used_at`, `last_used_ip`, `revoked_at`, `created_at`) cascading on user deletion.
- **`activity_logs`**: Chronological audit events (`event_type`, `category`, `description`, `status`, `ip_address`, `user_agent`, `created_at`).

---

## API Reference

### Authentication Endpoints (`/api/auth`)

| Method | Endpoint | Auth | CSRF | Description |
|---|---|---|---|---|
| `GET` | `/api/auth/csrf` | No | No | Issues/returns CSRF token cookie and payload |
| `GET` | `/api/auth/providers` | No | No | Reports whether Google, GitHub, and SMTP are configured |
| `POST` | `/api/auth/register` | No | Yes | Creates account, sends verification, sets session cookie (`201`) |
| `POST` | `/api/auth/login` | No | Yes | Authenticates credentials; sets cookie or returns 2FA challenge (`200`) |
| `POST` | `/api/auth/2fa/verify` | No | Yes | Verifies TOTP or backup code and issues session cookie (`200`) |
| `POST` | `/api/auth/passkey/login/options` | No | Yes | Generates single-use WebAuthn authentication options (discoverable or email-scoped) |
| `POST` | `/api/auth/passkey/login/verify` | No | Yes | Verifies WebAuthn assertion, checks counter, and issues session cookie (`200`) |
| `POST` | `/api/auth/logout` | Yes | Yes | Revokes current session in SQLite and clears cookie (`200`) |
| `GET` | `/api/auth/me` | Yes | No | Returns authenticated user profile and current session (`200`) |
| `POST` | `/api/auth/forgot-password` | No | Yes | Dispatches recovery instructions without revealing account existence (`200`) |
| `POST` | `/api/auth/reset-password` | No | Yes | Consumes single-use reset token, updates password, revokes all sessions (`200`) |
| `POST` | `/api/auth/verify-email` | No | Yes | Verifies primary or pending email address via single-use token (`200`) |
| `GET` | `/api/auth/oauth/:provider` | No | No | Starts Google/GitHub OAuth flow (when configured) |
| `GET` | `/api/auth/oauth/:provider/callback` | No | No | Completes OAuth code exchange and issues session cookie |

### User & Security Endpoints (`/api/user`)

| Method | Endpoint | Auth | CSRF | Description |
|---|---|---|---|---|
| `GET` | `/api/user/overview` | Yes | No | Returns user profile, active sessions, passkeys, recent activity, and summary stats |
| `GET` | `/api/user/profile` | Yes | No | Returns authenticated user profile |
| `PUT` | `/api/user/profile` | Yes | Yes | Updates full name, avatar preset/image, or requests verified email change |
| `POST` | `/api/user/email/resend-verification` | Yes | Yes | Re-dispatches email verification instructions |
| `PUT` | `/api/user/settings` | Yes | Yes | Persists security notification, remember-me, and reduced-motion preferences |
| `PUT` | `/api/user/password` | Yes | Yes | Verifies current password, updates hash, revokes other sessions |
| `GET` | `/api/user/sessions` | Yes | No | Lists all active non-expired sessions for the user |
| `DELETE` | `/api/user/sessions/:id` | Yes | Yes | Revokes a specific session belonging to the authenticated user |
| `DELETE` | `/api/user/sessions` | Yes | Yes | Signs out all other active sessions except the current one |
| `GET` | `/api/user/activity` | Yes | No | Lists audit activity filtered by `category` and optional `search` query |
| `GET` | `/api/user/activity/export` | Yes | No | Downloads filtered activity audit log as a formula-safe CSV file |
| `GET` | `/api/user/export` | Yes | No | Downloads portable JSON account archive (excluding password hashes & secrets) |
| `DELETE` | `/api/user/account` | Yes | Yes | Permanently deletes account after email + password verification |
| `POST` | `/api/user/2fa/setup` | Yes | Yes | Generates TOTP base32 secret, `otpauth://` URI, and server-side QR data URL |
| `POST` | `/api/user/2fa/enable` | Yes | Yes | Verifies 6-digit TOTP code, enables 2FA, returns 8 backup codes |
| `POST` | `/api/user/2fa/disable` | Yes | Yes | Verifies current password + TOTP code and disables 2FA |
| `GET` | `/api/user/passkeys` | Yes (`passkeys:read`) | No | Lists the authenticated user's registered passkeys (public metadata only) |
| `POST` | `/api/user/passkeys/register/options` | Session only | Yes | Generates single-use WebAuthn registration options excluding existing keys |
| `POST` | `/api/user/passkeys/register/verify` | Session only | Yes | Verifies attestation response and persists the new passkey (`201`) |
| `PATCH` | `/api/user/passkeys/:id` | Session only | Yes | Renames a passkey owned by the authenticated user |
| `DELETE` | `/api/user/passkeys/:id` | Session only | Yes | Removes a passkey owned by the authenticated user |
| `GET` | `/api/user/tokens` | Session only | No | Lists the user's API tokens (metadata only) and available scopes |
| `POST` | `/api/user/tokens` | Session only | Yes | Creates a scoped personal API token and returns plaintext once (`201`) |
| `POST` | `/api/user/tokens/:id/revoke` | Session only | Yes | Immediately revokes an active API token owned by the user |
| `DELETE` | `/api/user/tokens/:id` | Session only | Yes | Permanently deletes an API token record owned by the user |

> **Bearer Token Scopes**: `GET /api/auth/me`, `GET /api/user/overview`, and `GET /api/user/profile` accept `profile:read`; `GET /api/user/sessions` accepts `sessions:read`; `DELETE /api/user/sessions/:id` accepts `sessions:revoke`; `GET /api/user/activity` and `/export` accept `activity:read`; `GET /api/user/passkeys` accepts `passkeys:read`; `GET /api/user/export` accepts `account:export`. All other state-changing and credential endpoints require a browser session cookie and CSRF token.

---

## Environment Variables

Copy `.env.example` to `.env` and configure values as needed:

| Variable | Default / Required | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP server port (`0.0.0.0:3000`) |
| `NODE_ENV` | `development` | Set to `production` when deploying behind HTTPS |
| `APP_URL` | `http://localhost:3000` | Base URL used in verification, reset, and OAuth callbacks |
| `SESSION_SECRET` | Auto-generated in dev | Signing/entropy secret for production environments |
| `CSRF_SECRET` | Auto-generated in dev | CSRF entropy secret for production environments |
| `BCRYPT_ROUNDS` | `12` | Adaptive bcrypt work factor (`8`–`14`) |
| `SQLITE_DB_PATH` | `./data/nexus_auth.db` | File path for SQLite database storage |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Optional | Enables real SMTP email delivery via Nodemailer; when unset, single-use links log safely to the server console in development |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALLBACK_URL` | Optional | Enables Google OAuth 2.0 sign-in button and routes |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_CALLBACK_URL` | Optional | Enables GitHub OAuth 2.0 sign-in button and routes |
| `WEBAUTHN_RP_NAME`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`, `WEBAUTHN_REQUIRE_UV` | Optional | Overrides WebAuthn relying party metadata (defaults automatically to the request host and origin) |

---

## Installation & Running

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Create environment configuration**:
   ```bash
   cp .env.example .env
   ```

3. **Start the development server**:
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000` in your browser. The SQLite database schema is created automatically on first launch.

4. **Start in production mode**:
   ```bash
   NODE_ENV=production npm start
   ```

---

## Testing & Verification

Run the automated unit and integration test suite (`node:test`):
```bash
npm test
```

Verify syntax and build integrity:
```bash
npm run build && npm run lint
```
