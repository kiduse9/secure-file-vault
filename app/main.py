"""FastAPI application and password-based email authentication routes."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from fastapi.templating import Jinja2Templates

from app import auth

app = FastAPI(title="Secure File Vault", description="A security-first encrypted file vault.",
              version="0.2.0", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


class CredentialsRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class EmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class VerifyRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class PasswordResetRequest(BaseModel):
    password: str = Field(min_length=12, max_length=128)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
            "object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'"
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
    return request.client.host if request.client else "unknown"


async def _audit_safely(user_id: str | None, event: str, request: Request) -> None:
    try:
        await auth._audit(user_id, event, request)
    except Exception:
        return


async def _apply_limits(email: str, request: Request, action: str, email_limit: int = 3) -> None:
    ip = _client_ip(request)
    email_allowed = await auth._consume_limit("email:" + email, action + "_email", email_limit, 600)
    ip_allowed = await auth._consume_limit("ip:" + ip, action + "_ip", 10, 600)
    if not email_allowed or not ip_allowed:
        raise HTTPException(status_code=429, detail="Too many requests. Please wait before trying again.")


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def home(request: Request) -> HTMLResponse:
    session = await auth.get_session(request)
    return templates.TemplateResponse(request=request, name="index.html",
                                      context={"title": "Secure File Vault", "signed_in": session is not None})


@app.get("/reset-password", response_class=HTMLResponse, include_in_schema=False)
async def reset_password_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="index.html",
                                      context={"title": "Reset password", "signed_in": False, "reset_mode": True})


@app.post("/api/auth/register")
async def register(payload: CredentialsRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    await _apply_limits(email, request, "register")
    await auth.register_with_password(email, payload.password)
    return JSONResponse({"message": "If registration can be completed, a verification code has been sent. Check your email."})


@app.post("/api/auth/verify-registration")
async def verify_registration(payload: VerifyRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    await _apply_limits(email, request, "verify_registration", email_limit=5)
    user_id = await auth.verify_signup_code(email, payload.code)
    token = await auth.create_session(user_id)
    response = JSONResponse({"message": "Email verified. You are signed in."})
    auth.set_session_cookie(response, token)
    await _audit_safely(user_id, "login_success", request)
    return response


@app.post("/api/auth/login")
async def login(payload: CredentialsRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    await _apply_limits(email, request, "login")
    try:
        user_id, _ = await auth.login_with_password(email, payload.password)
        token = await auth.create_session(user_id)
    except HTTPException:
        await _audit_safely(None, "login_failure", request)
        raise
    response = JSONResponse({"message": "Signed in."})
    auth.set_session_cookie(response, token)
    await _audit_safely(user_id, "login_success", request)
    return response


@app.post("/api/auth/forgot-password")
async def forgot_password(payload: EmailRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    await _apply_limits(email, request, "recovery")
    await auth.request_password_recovery(email)
    return JSONResponse({"message": "If an account exists for that address, a recovery code has been sent."})


@app.post("/api/auth/verify-recovery")
async def verify_recovery(payload: VerifyRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    email = payload.email.strip().lower()
    await _apply_limits(email, request, "verify_recovery", email_limit=5)
    recovery_token = await auth.verify_recovery_code(email, payload.code)
    response = JSONResponse({"message": "Email verified. Choose your new password."})
    auth.set_recovery_cookie(response, recovery_token)
    return response


@app.post("/api/auth/reset-password")
async def reset_password(payload: PasswordResetRequest, request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    recovery_token = request.cookies.get(auth.RECOVERY_COOKIE_NAME)
    if not recovery_token:
        raise HTTPException(status_code=401, detail="Verify your recovery email before changing the password.")
    await auth.update_password(recovery_token, payload.password)
    response = JSONResponse({"message": "Your password has been updated. Please sign in."})
    auth.clear_recovery_cookie(response)
    return response


@app.post("/api/auth/logout")
async def logout(request: Request) -> JSONResponse:
    auth.require_same_origin(request)
    await auth.revoke_session(request)
    response = JSONResponse({"message": "Signed out."})
    response.delete_cookie(auth.COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")
    return response
