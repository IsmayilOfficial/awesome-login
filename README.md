# NEXUS AUTH

**Your Identity. Your Security. Your Control.**

NEXUS AUTH is a full-stack enterprise authentication and identity management platform evolved from the original *Awesome Login* HTML/CSS form into a complete Node.js, Express, and SQLite application.

---

## Architecture & Tech Stack

- **Backend**: Node.js 22 + Express 5
- **Database**: SQLite via Node built-in `node:sqlite` (`WAL` mode, foreign keys, parameterized queries)
- **Authentication & Security**:
  - `bcryptjs` adaptive password hashing
  - Opaque HTTP-only session cookies stored as SHA-256 digests in SQLite
  - Double-submit CSRF tokens (`X-CSRF-Token` + Origin host verification)
  - Sliding-window IP rate limiting + per-account failed-login lockout
  - RFC 6238 TOTP Two-Factor Authentication with single-use backup recovery codes
  - Single-use, 15-minute password reset tokens (never returned in HTTP responses)
- **Frontend**: Modular Vanilla HTML, CSS (`style.css`, `dashboard.css`, `responsive.css`), and ES Module JavaScript (`app.js`, `auth.js`, `dashboard.js`, `api.js`, `ui.js`, `validation.js`)

---

## Project Structure

```text
.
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
│       ├── dashboard.js
│       ├── ui.js
│       └── validation.js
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
│   │   └── userService.js
│   └── utils/
│       ├── crypto.js
│       ├── totp.js
│       ├── userAgent.js
│       └── validation.js
├── tests/
│   ├── auth.test.js
│   └── validation.test.js
├── .env.example
├── .gitignore
├── metadata.json
├── package.json
└── server.js
```

---

## Installation & Setup

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Configure environment variables**:
   ```bash
   cp .env.example .env
   ```
   Update `.env` with your production `SESSION_SECRET`, `CSRF_SECRET`, `APP_URL`, and optional SMTP/OAuth credentials. When `SESSION_SECRET` or `CSRF_SECRET` are omitted in local development, cryptographic in-memory keys are generated automatically at startup.

3. **Database initialization**:
   The SQLite database and schema (`users`, `sessions`, `password_reset_tokens`, `email_verification_tokens`, `two_factor_challenges`, `activity_logs`) are automatically initialized on startup at `SQLITE_DB_PATH` (default `./data/nexus_auth.db`).

4. **Run the server**:
   ```bash
   npm run dev
   ```
   Or for production:
   ```bash
   NODE_ENV=production npm start
   ```
   The app listens on `http://0.0.0.0:3000`.

---

## Optional External Integrations

- **SMTP Email Delivery (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`)**:
  When configured, password recovery and email verification links are sent via Nodemailer. When left blank in development, single-use links are logged safely to the server console and are never exposed in API responses.
- **Google & GitHub OAuth 2.0 (`GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET`)**:
  Social sign-in buttons appear automatically on the Login view only when valid provider credentials are configured in the environment.

---

## Testing & Verification

Run the automated unit and integration test suite:
```bash
npm test
```

Run build and syntax verification:
```bash
npm run build && npm run lint
```
