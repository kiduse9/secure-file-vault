# Secure File Vault

A security-first encrypted file vault for a Computer System Security project.

**Current status: Phase 1 foundation.** Authentication, file encryption, uploads, unlock flows, previews, and deletion are not implemented yet. Do not upload real or sensitive files to this foundation build.

## Architecture

- FastAPI + Jinja2 + plain CSS/vanilla JavaScript.
- Vercel Python runtime.
- Supabase Auth, Postgres, and a private Storage bucket.
- Python `cryptography` for AES-256-GCM; no custom cryptographic primitives.
- Browser-facing code never receives Supabase secret credentials or master encryption keys.

## Local setup

Requires Python 3.12.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. Run tests with:

```bash
pytest -q
```

The home page and `/health` are the only application routes in Phase 1.

## Supabase setup

1. Create or select a dedicated Supabase project and ensure its status is ACTIVE.
2. Apply `migrations/001_initial_schema.sql` in the SQL Editor.
3. The migration enables RLS on every application table and creates a private `vault` Storage bucket. It deliberately creates no client-facing RLS or Storage policies.
4. Configure the project URL and secret key only in server-side environment variables.

The existing Supabase projects known to this workspace were paused when Phase 1 began. No project was resumed and no migration was applied.

## Environment variables

Copy `.env.example` to `.env` and fill values locally. In Vercel, add them under Project Settings → Environment Variables. Never put secrets in source files, browser JavaScript, screenshots, commits, or chat messages.

Generate independent secrets:

```bash
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Use the first output for `MASTER_KEY` and the second for `OTP_PEPPER`. Store secure backups. Losing the master key means encrypted files cannot be recovered.

## Vercel

Vercel detects FastAPI from the pinned dependency and the `app` object exported by `app/main.py`. Connect this GitHub repository to a Vercel project and deploy from the repository root. The first deployment of a new project may target Production; verify the target before deploying.

## Security status and limitations

See [SECURITY.md](SECURITY.md). This design is server-side encryption, **not zero-knowledge encryption**: the trusted application server has the key material needed to decrypt user files. Anyone who obtains both the encrypted data and the server's master key can decrypt it.

## Development phases

1. Foundation, schema, and deployment skeleton.
2. Passwordless login and server sessions.
3. Chunked authenticated encryption and crypto tests.
4. Encrypted upload pipeline and locked file view.
5. Unlock codes, previews, downloads, and deletion.
6. Settings, phone verification, SMS option, and UI polish.
7. Security review and remediation.

Each phase is tested and committed separately. Work pauses for approval before the next phase.
