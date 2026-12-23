"""Supabase email OTP and opaque, server-side application sessions."""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import HTTPException, Request, Response

from app.config import settings

COOKIE_NAME = "__Host-vault_session"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class AuthConfigurationError(RuntimeError):
    pass


def _required_settings() -> tuple[str, str, str]:
    if not settings.supabase_url or not settings.supabase_secret_key or not settings.supabase_publishable_key:
        raise AuthConfigurationError("Authentication is not configured.")
    return settings.supabase_url, settings.supabase_secret_key, settings.supabase_publishable_key


def _headers(api_key: str, bearer: str | None = None) -> dict[str, str]:
    # Supabase's Data API expects the API key in both headers for direct REST
    # requests. The API gateway recognizes opaque sb_ keys and translates them
    # internally; an actual user JWT overrides the API-key bearer when supplied.
    headers = {
        "apikey": api_key,
        "Authorization": f"Bearer {bearer or api_key}",
        "Content-Type": "application/json",
    }
    return headers


async def _auth_post(path: str, payload: dict[str, Any]) -> httpx.Response:
    base, _, publishable = _required_settings()
    async with httpx.AsyncClient(timeout=10.0) as client:
        return await client.post(
            f"{base}/auth/v1/{path}",
            headers=_headers(publishable),
            json=payload,
        )


async def request_email_code(email: str) -> None:
    if not EMAIL_RE.fullmatch(email) or len(email) > 254:
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    response = await _auth_post("otp", {"email": email.lower(), "create_user": True})
    if response.status_code >= 400:
        # Do not disclose whether an account exists or expose provider diagnostics.
        raise HTTPException(status_code=503, detail="We couldn't send a code right now. Try again later.")


async def _db_request(method: str, path: str, *, params: list[tuple[str, str]] | None = None,
                      payload: Any = None, prefer: str | None = None) -> httpx.Response:
    base, secret, _ = _required_settings()
    headers = _headers(secret)
    if prefer:
        headers["Prefer"] = prefer
    async with httpx.AsyncClient(timeout=10.0) as client:
        return await client.request(
            method, f"{base}/rest/v1/{path}", headers=headers, params=params, json=payload
        )


async def _consume_limit(subject: str, action: str, limit: int, seconds: int) -> bool:
    _, secret, _ = _required_settings()
    digest = "\\x" + hashlib.sha256(subject.encode("utf-8")).hexdigest()
    response = await _db_request(
        "POST", "rpc/consume_rate_limit",
        payload={
            "p_subject_digest": digest,
            "p_action": action,
            "p_limit": limit,
            "p_window_seconds": seconds,
        },
    )
    if response.status_code >= 400:
        # Fail closed: auth is unavailable if the persistent limiter is unavailable.
        raise HTTPException(status_code=503, detail="Authentication is temporarily unavailable.")
    return response.json() is True


async def _audit(user_id: str | None, event: str, request: Request) -> None:
    forwarded = request.client.host if request.client else "unknown"
    digest = "\\x" + hashlib.sha256(forwarded.encode("utf-8")).hexdigest()
    result = await _db_request(
        "POST", "audit_log",
        payload={"user_id": user_id, "event_type": event, "ip_digest": digest},
        prefer="return=minimal",
    )
    # Audit failures should not turn a successful login into a user-visible failure.
    if result.status_code >= 400:
        return


async def verify_email_code(email: str, code: str) -> tuple[str, str]:
    if not EMAIL_RE.fullmatch(email) or len(code) != 6 or not code.isascii() or not code.isdigit():
        raise HTTPException(status_code=400, detail="The email or code is invalid.")
    response = await _auth_post(
        "verify", {"email": email.lower(), "token": code, "type": "email"}
    )
    if response.status_code >= 400:
        raise HTTPException(status_code=400, detail="The email or code is invalid.")
    data = response.json()
    user = data.get("user") or {}
    user_id = user.get("id")
    if not isinstance(user_id, str):
        raise HTTPException(status_code=401, detail="The email or code is invalid.")
    return user_id, email.lower()


async def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = "\\x" + hashlib.sha256(token.encode("ascii")).hexdigest()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.session_ttl_minutes)
    response = await _db_request(
        "POST", "sessions",
        payload={
            "user_id": user_id,
            "token_hash": token_hash,
            "expires_at": expires.isoformat(),
        },
        prefer="return=minimal",
    )
    if response.status_code >= 400:
        raise HTTPException(status_code=503, detail="Sign-in is temporarily unavailable.")
    return token


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, token, max_age=settings.session_ttl_minutes * 60,
        httponly=True, secure=True, samesite="strict", path="/",
    )


async def get_session(request: Request) -> dict[str, str] | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token or len(token) > 128:
        return None
    token_hash = "\\x" + hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    response = await _db_request(
        "GET", "sessions",
        params=[
            ("select", "id,user_id,expires_at,revoked_at"),
            ("token_hash", f"eq.{token_hash}"),
            ("expires_at", f"gt.{now}"),
            ("revoked_at", "is.null"),
            ("limit", "1"),
        ],
    )
    if response.status_code >= 400:
        return None
    rows = response.json()
    return rows[0] if rows else None


async def revoke_session(request: Request) -> None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return
    token_hash = "\\x" + hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    await _db_request(
        "PATCH", "sessions",
        params=[("token_hash", f"eq.{token_hash}"), ("revoked_at", "is.null")],
        payload={"revoked_at": datetime.now(timezone.utc).isoformat()},
        prefer="return=minimal",
    )


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Request origin rejected.")
    expected = settings.app_origin.rstrip("/") if settings.app_origin else str(request.base_url).rstrip("/")
    if origin.rstrip("/") != expected:
        raise HTTPException(status_code=403, detail="Request origin rejected.")
