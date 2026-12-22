-- Secure File Vault: initial schema.
-- Apply only to a dedicated Supabase project after confirming it is active.
-- All application data is accessed by the trusted FastAPI server.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
    user_id uuid primary key references auth.users(id) on delete cascade,
    phone_e164 text,
    phone_verified_at timestamptz,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint profiles_phone_format check (
        phone_e164 is null or phone_e164 ~ '^\+[1-9][0-9]{7,14}$'
    )
);

create table if not exists public.sessions (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users(id) on delete cascade,
    token_hash bytea not null unique,
    created_at timestamptz not null default now(),
    expires_at timestamptz not null,
    last_seen_at timestamptz not null default now(),
    unlock_expires_at timestamptz,
    revoked_at timestamptz,
    constraint sessions_expiry_order check (expires_at > created_at)
);
create index if not exists sessions_user_active_idx
    on public.sessions(user_id, expires_at) where revoked_at is null;

create table if not exists public.otp_codes (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users(id) on delete cascade,
    session_id uuid references public.sessions(id) on delete cascade,
    purpose text not null check (purpose in ('login', 'unlock', 'phone_verify')),
    code_mac bytea not null,
    created_at timestamptz not null default now(),
    expires_at timestamptz not null,
    attempts integer not null default 0 check (attempts >= 0),
    max_attempts integer not null default 5 check (max_attempts between 1 and 5),
    used_at timestamptz,
    cancelled_at timestamptz,
    constraint otp_expiry_order check (expires_at > created_at)
);
create index if not exists otp_codes_active_idx
    on public.otp_codes(user_id, purpose, expires_at)
    where used_at is null and cancelled_at is null;

create table if not exists public.files (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users(id) on delete cascade,
    storage_prefix text not null unique,
    category text not null check (category in ('Photos', 'Videos', 'Text', 'Documents', 'Other')),
    size_bytes bigint not null check (size_bytes >= 0 and size_bytes <= 52428800),
    piece_count integer not null check (piece_count > 0),
    wrapped_key bytea not null,
    wrapped_key_nonce bytea not null,
    key_version smallint not null default 1,
    encrypted_metadata bytea not null,
    metadata_nonce bytea not null,
    status text not null default 'uploading' check (status in ('uploading', 'ready', 'deleting')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    deleted_at timestamptz
);
create index if not exists files_owner_created_idx
    on public.files(user_id, created_at desc) where deleted_at is null;

create table if not exists public.audit_log (
    id bigint generated always as identity primary key,
    user_id uuid references auth.users(id) on delete set null,
    event_type text not null check (event_type in (
        'login_success', 'login_failure', 'unlock_success', 'unlock_failure',
        'upload_started', 'upload_completed', 'download', 'delete',
        'phone_verification', 'session_revoked'
    )),
    occurred_at timestamptz not null default now(),
    ip_digest bytea,
    details jsonb not null default '{}'::jsonb
);
create index if not exists audit_log_user_time_idx
    on public.audit_log(user_id, occurred_at desc);

create table if not exists public.rate_limits (
    id bigint generated always as identity primary key,
    subject_digest bytea not null,
    action text not null,
    window_started_at timestamptz not null,
    request_count integer not null default 0 check (request_count >= 0),
    unique(subject_digest, action, window_started_at)
);

-- Defense in depth: RLS is enabled and no anon/authenticated policies are created.
alter table public.profiles enable row level security;
alter table public.sessions enable row level security;
alter table public.otp_codes enable row level security;
alter table public.files enable row level security;
alter table public.audit_log enable row level security;
alter table public.rate_limits enable row level security;

-- Private encrypted-object bucket. No client-facing Storage policies are created.
insert into storage.buckets (id, name, public, file_size_limit)
values ('vault', 'vault', false, 52428800)
on conflict (id) do update
set public = false, file_size_limit = excluded.file_size_limit;

-- No plaintext filenames, MIME types, OTP values, session tokens, or file content
-- are stored in these tables. Metadata is authenticated-encrypted by the app.
