"""FastAPI application and passwordless email authentication routes."""
from __future__ import annotations

import hashlib
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from fastapi.templating import Jinja2Templates

from app import auth

app = FastAPI(
    title="Secure File Vault",
    description="A security-first encrypted file vault.",
    version="0.1.0",
    docs_url=None,
    redoc_url=None,
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


class EmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class VerifyRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; "
            "style-src 'self'; script-src 'self'; connect-src 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        return response


app.add_middleware(SecurityHeadersMiddleware)


def _client_ip(request: Request) -> str:
    # Use the direct peer address; do not trust user-supplied forwarding headers.
    return request.client.host if request.client else "unknown"


async def _audit_safely(user_id: str | None, event: str, request: Request) -> None:
    try:
        await auth._audit(user_id, event, request)
    except Exception:
        # Audit transport failure must not expose provider diagnostics or tokens.
        return


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def home(request: Request) -> HTMLResponse:
    session = await auth.get_session(request)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"title": "Secure File Vault", "signed_in": session is not None},
    )


@app.post("/api/auth/request-code")
async def request_code(payload: EmailRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    ip = _client_ip(request)

    email_allowed = await auth._consume_limit(
        "email:" + email, "login_email", limit=3, seconds=600
    )
    ip_allowed = await auth._consume_limit(
        "ip:" + ip, "login_ip", limit=10, seconds=600
    )
    if not email_allowed or not ip_allowed:
        raise HTTPException(status_code=429, detail="Too many requests. Please wait before trying again.")

    await auth.request_email_code(email)
    return JSONResponse({"message": "If this address can receive a sign-in code, one has been sent. Check your inbox and spam folder."})


@app.post("/api/auth/verify")
async def verify_code(payload: VerifyRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    ip = _client_ip(request)

    email_allowed = await auth._consume_limit(
        "email:" + email, "verify_email", limit=5, seconds=300
    )
    ip_allowed = await auth._consume_limit(
        "ip:" + ip, "verify_ip", limit=10, seconds=300
    )
    if not email_allowed or not ip_allowed:
        raise HTTPException(status_code=429, detail="Too many attempts. Request a new code later.")

    try:
        user_id, _ = await auth.verify_email_code(email, payload.code)
    except HTTPException:
        await _audit_safely(None, "login_failure", request)
        raise

    token = await auth.create_session(user_id)
    response = JSONResponse({"message": "Signed in."})
    auth.set_session_cookie(response, token)
    await _audit_safely(user_id, "login_success", request)
    return response


@app.post("/api/auth/logout")
async def logout(request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    await auth.revoke_session(request)
    response = JSONResponse({"message": "Signed out."})
    response.delete_cookie(
        auth.COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict"
    )
    return response
