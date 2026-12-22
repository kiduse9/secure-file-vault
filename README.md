# Secure File Vault

A security-first encrypted file vault for a Computer System Security project.

**Current status: Phase 2 authentication.** Passwordless email OTP and server-side sessions are implemented. File encryption, uploads, unlock flows, previews, and deletion are not implemented yet. Do not upload real or sensitive files.

## Architecture

- FastAPI + Jinja2 + plain CSS/vanilla JavaScript.
- Vercel Python runtime.
- Supabase Auth, Postgres, and a private Storage bucket.
- Python `cryptography` for AES-256-GCM; no custom cryptographic primitives.
- Browser-facing code never receives Supabase secret credentials or master encryption keys.
- Supabase Auth issues and verifies email OTPs; the application stores only a SHA-256 hash of its own random session token.

## Local setup

Requires Python 3.12.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. Run tests with `pytest -q`. The production session cookie is Secure and intended for HTTPS; local browser authentication may require a local HTTPS proxy.

## Supabase setup

1. Use a dedicated Supabase project for this application.
2. Apply `migrations/001_initial_schema.sql` and `migrations/002_auth_rate_limit.sql` (both have been applied to the connected Secure File Vault project).
3. The schema enables RLS on every application table and creates a private `vault` Storage bucket. No client-facing RLS or Storage policies are created.
4. Set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and `SUPABASE_SECRET_KEY` in server-side environment variables. The secret key must never be exposed to browser code.
5. In Authentication → Email Templates, configure the Magic Link and Confirm Signup templates to render the one-time token using `{{ .Token }}`. Configure a production SMTP provider before relying on email delivery; Supabase's default mail service is not intended for production delivery.

## Authentication flow

1. Browser requests a code for an email address.
2. The backend applies database-backed limits per email and IP, then asks Supabase Auth to send an email OTP.
3. Browser submits the six-digit code. The backend asks Supabase Auth to verify it.
4. On success, the backend creates a cryptographically random application session token. Only its SHA-256 hash is stored in Postgres.
5. The raw token is sent only in an HttpOnly, Secure, SameSite=Strict cookie. Logout revokes the server-side session.

The code request response is intentionally generic to reduce account enumeration. The current phase does not implement unlock codes, phone/SMS verification, or file operations.

## Environment variables

Copy `.env.example` to `.env` and fill values locally. In Vercel, add them under Project Settings → Environment Variables. Never put secrets in source files, browser JavaScript, screenshots, commits, or chat messages.

Generate independent secrets for the later encryption phase:

```bash
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Use the first output for `MASTER_KEY` and the second for `OTP_PEPPER`. Store secure backups. Losing the master key means encrypted files cannot be recovered.

## Vercel

Vercel detects FastAPI from the pinned dependency and the `app` object exported by `app/main.py`. Deploy from the repository root. The app uses HTTPS-only session cookies.

## Security status and limitations

See [SECURITY.md](SECURITY.md). This design is server-side encryption, **not zero-knowledge encryption**: the trusted application server has the key material needed to decrypt user files. Anyone who obtains both the encrypted data and the server's master key can decrypt it.

## Development phases

1. Foundation, schema, and deployment skeleton — complete.
2. Passwordless login and server sessions — implementation complete; verify email delivery and deployment.
3. Chunked authenticated encryption and crypto tests.
4. Encrypted upload pipeline and locked file view.
5. Unlock codes, previews, downloads, and deletion.
6. Settings, phone verification, SMS option, and UI polish.
7. Security review and remediation.

Each phase is tested and committed separately. Work pauses for approval before the next phase.
