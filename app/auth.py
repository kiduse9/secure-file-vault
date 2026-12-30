"""Supabase password authentication and opaque, server-side application sessions."""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from fastapi import HTTPException, Request, Response

from app.config import settings

COOKIE_NAME = "__Host-vault_session"
RECOVERY_COOKIE_NAME = "__Host-vault_recovery"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class AuthConfigurationError(RuntimeError):
    pass


def _required_settings() -> tuple[str, str, str]:
    if not settings.supabase_url or not settings.supabase_secret_key or not settings.supabase_publishable_key:
        raise AuthConfigurationError("Authentication is not configured.")
    return settings.supabase_url, settings.supabase_secret_key, settings.supabase_publishable_key


def _headers(api_key: str, bearer: str | None = None) -> dict[str, str]:
    headers = {
        "apikey": api_key,
        "Authorization": f"Bearer {bearer or api_key}",
        "Content-Type": "application/json",
    }
    return headers


async def _auth_request(method: str, path: str, payload: dict[str, Any],
                        bearer: str | None = None) -> httpx.Response:
    base, _, publishable = _required_settings()
    async with httpx.AsyncClient(timeout=10.0) as client:
        return await client.request(
            method, f"{base}/auth/v1/{path}",
            headers=_headers(publishable, bearer), json=payload,
        )


async def _auth_post(path: str, payload: dict[str, Any]) -> httpx.Response:
    return await _auth_request("POST", path, payload)


def _valid_email(email: str) -> bool:
    return len(email) <= 254 and EMAIL_RE.fullmatch(email) is not None


def _valid_password(password: str) -> bool:
    return 12 <= len(password) <= 128


async def register_with_password(email: str, password: str) -> None:
    if not _valid_email(email) or not _valid_password(password):
        raise HTTPException(status_code=400, detail="Enter a valid email and a password of at least 12 characters.")
    response = await _auth_post("signup", {"email": email.lower(), "password": password})
    if response.status_code >= 400:
        # Supabase may return an existing-account response; do not disclose account state.
        raise HTTPException(status_code=400, detail="We couldn't create the account. Check your details or try signing in.")


async def login_with_password(email: str, password: str) -> tuple[str, str]:
    if not _valid_email(email) or not password or len(password) > 128:
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    response = await _auth_post("token?grant_type=password", {"email": email.lower(), "password": password})
    if response.status_code >= 400:
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    data = response.json()
    user = data.get("user") or {}
    user_id = user.get("id")
    if not isinstance(user_id, str) or not user.get("email_confirmed_at"):
        raise HTTPException(status_code=403, detail="Please verify your email before signing in.")
    return user_id, email.lower()


async def request_password_recovery(email: str) -> None:
    if not _valid_email(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    response = await _auth_post("recover", {"email": email.lower()})
    if response.status_code >= 400:
        # Keep account existence private and make the public response generic.
        return


async def verify_signup_code(email: str, code: str) -> str:
    return await _verify_email_otp(email, code, "signup")


async def verify_recovery_code(email: str, code: str) -> str:
    response = await _auth_post("verify", {"email": email.lower(), "token": code, "type": "recovery"})
    if response.status_code >= 400:
        raise HTTPException(status_code=400, detail="The email or verification code is invalid or expired.")
    access_token = response.json().get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise HTTPException(status_code=400, detail="The email or verification code is invalid or expired.")
    return access_token


async def _verify_email_otp(email: str, code: str, otp_type: str) -> str:
    if not _valid_email(email) or len(code) != 6 or not code.isascii() or not code.isdigit():
        raise HTTPException(status_code=400, detail="The email or verification code is invalid.")
    response = await _auth_post("verify", {"email": email.lower(), "token": code, "type": otp_type})
    if response.status_code >= 400:
        raise HTTPException(status_code=400, detail="The email or verification code is invalid or expired.")
    user = response.json().get("user") or {}
    user_id = user.get("id")
    if not isinstance(user_id, str) or not user.get("email_confirmed_at"):
        raise HTTPException(status_code=400, detail="The email or verification code is invalid or expired.")
    return user_id


async def update_password(recovery_token: str, password: str) -> None:
    if not _valid_password(password):
        raise HTTPException(status_code=400, detail="Choose a password between 12 and 128 characters.")
    response = await _auth_request("PUT", "user", {"password": password}, bearer=recovery_token)
    if response.status_code >= 400:
        raise HTTPException(status_code=400, detail="The password reset session has expired. Request another recovery email.")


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
    digest = "\\x" + hashlib.sha256(subject.encode("utf-8")).hexdigest()
    response = await _db_request(
        "POST", "rpc/consume_rate_limit",
        payload={"p_subject_digest": digest, "p_action": action,
                 "p_limit": limit, "p_window_seconds": seconds},
    )
    if response.status_code >= 400:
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
    if result.status_code >= 400:
        return


async def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = "\\x" + hashlib.sha256(token.encode("ascii")).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.session_ttl_minutes)
    response = await _db_request(
        "POST", "sessions",
        payload={"user_id": user_id, "token_hash": token_hash, "expires_at": expires.isoformat()},
        prefer="return=minimal",
    )
    if response.status_code >= 400:
        raise HTTPException(status_code=503, detail="Sign-in is temporarily unavailable.")
    return token


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(COOKIE_NAME, token, max_age=settings.session_ttl_minutes * 60,
                        httponly=True, secure=True, samesite="strict", path="/")


def set_recovery_cookie(response: Response, token: str) -> None:
    response.set_cookie(RECOVERY_COOKIE_NAME, token, max_age=600,
                        httponly=True, secure=True, samesite="strict", path="/")


def clear_recovery_cookie(response: Response) -> None:
    response.delete_cookie(RECOVERY_COOKIE_NAME, path="/", secure=True,
                           httponly=True, samesite="strict")


async def get_session(request: Request) -> dict[str, str] | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token or len(token) > 128:
        return None
    token_hash = "\\x" + hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    response = await _db_request(
        "GET", "sessions",
        params=[("select", "id,user_id,expires_at,revoked_at"), ("token_hash", f"eq.{token_hash}"),
                ("expires_at", f"gt.{now}"), ("revoked_at", "is.null"), ("limit", "1")],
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
