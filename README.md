# Secure File Vault

A security-first encrypted file vault for a Computer System Security project.

**Current status: Phase 2 authentication.** Email/password registration and login, email verification, password recovery, and server-side application sessions are implemented in the current branch. File encryption, uploads, unlock flows, previews, and deletion are not implemented yet. Do not upload real or sensitive files.

## Architecture

- FastAPI + Jinja2 + plain CSS/vanilla JavaScript.
- Vercel Python runtime.
- Supabase Auth, Postgres, and a private Storage bucket.
- Python `cryptography` for AES-256-GCM; no custom cryptographic primitives.
- Browser-facing code never receives Supabase secret credentials or master encryption keys.
- Supabase Auth verifies registration and password recovery; the application stores only a SHA-256 hash of its own random session token.

## Authentication flow

1. Registration accepts an email and a user-chosen password (12–128 characters).
2. Supabase sends an email verification code. No application session is issued until the code is verified.
3. Normal login uses email and password; it does not send a code each time.
4. Forgot password sends a recovery email. The user verifies the recovery code, then chooses and confirms a new password.
5. Recovery access tokens are held only in a short-lived HttpOnly, Secure, SameSite=Strict cookie; they are never returned to browser JavaScript.
6. The backend creates opaque application sessions. Only a SHA-256 hash is stored in Postgres.

All authentication actions use database-backed rate limits. Public responses avoid disclosing whether an email address has an account. Passwords are handled by Supabase Auth and are never stored by this application.

## Supabase setup

1. Use the dedicated Secure File Vault Supabase project, not StadiumBet.
2. Apply `migrations/001_initial_schema.sql` and `migrations/002_auth_rate_limit.sql`.
3. In Supabase Authentication settings, require email confirmation.
4. Configure the Confirm Signup and Reset Password email templates to include the six-digit token using `{{ .Token }}`.
5. Configure a verified production SMTP sender before relying on delivery.
6. Set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and `SUPABASE_SECRET_KEY` as server-side Vercel environment variables. Never expose the secret key to browser code.

## Local setup

Requires Python 3.12.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Run tests with `pytest -q`. The production session cookie is Secure and intended for HTTPS.

## Security status and limitations

See [SECURITY.md](SECURITY.md). This design is server-side encryption, **not zero-knowledge encryption**: the trusted application server has the key material needed to decrypt user files. Anyone who obtains both the encrypted data and the server's master key can decrypt it.

## Development phases

1. Foundation, schema, and deployment skeleton — complete.
2. Email/password authentication and server sessions — implementation in progress; verify tests, SMTP delivery, and deployment.
3. Chunked authenticated encryption and crypto tests.
4. Encrypted upload pipeline and locked file view.
5. Unlock codes, previews, downloads, and deletion.
6. Settings, phone verification, SMS option, and UI polish.
7. Security review and remediation.

Each phase is tested and committed separately. Work pauses for approval before the next phase.
