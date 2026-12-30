from fastapi.testclient import TestClient

from app import main


def _patch_common(monkeypatch):
    async def same_origin(request):
        return None

    async def consume(subject, action, limit, seconds):
        return True

    monkeypatch.setattr(main.auth, "require_same_origin", same_origin)
    monkeypatch.setattr(main.auth, "_consume_limit", consume)


def test_registration_starts_supabase_signup(monkeypatch):
    _patch_common(monkeypatch)
    calls = []

    async def register(email, password):
        calls.append((email, password))

    monkeypatch.setattr(main.auth, "register_with_password", register)
    response = TestClient(main.app).post(
        "/api/auth/register",
        json={"email": " Person@Example.com ", "password": "a-strong-password"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 200
    assert calls == [("person@example.com", "a-strong-password")]
    assert "verification code" in response.json()["message"].lower()


def test_registration_verification_creates_app_session(monkeypatch):
    _patch_common(monkeypatch)

    async def verify(email, code):
        assert email == "person@example.com"
        assert code == "123456"
        return "user-uuid"

    async def create_session(user_id):
        assert user_id == "user-uuid"
        return "opaque-session-token"

    async def audit(user_id, event, request):
        return None

    monkeypatch.setattr(main.auth, "verify_signup_code", verify)
    monkeypatch.setattr(main.auth, "create_session", create_session)
    monkeypatch.setattr(main.auth, "_audit", audit)
    response = TestClient(main.app).post(
        "/api/auth/verify-registration",
        json={"email": "Person@Example.com", "code": "123456"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "__host-vault_session" in cookie and "httponly" in cookie and "secure" in cookie


def test_login_uses_password_and_sets_session(monkeypatch):
    _patch_common(monkeypatch)

    async def login(email, password):
        assert email == "person@example.com"
        assert password == "a-strong-password"
        return "user-uuid", email

    async def create_session(user_id):
        return "opaque-session-token"

    async def audit(user_id, event, request):
        return None

    monkeypatch.setattr(main.auth, "login_with_password", login)
    monkeypatch.setattr(main.auth, "create_session", create_session)
    monkeypatch.setattr(main.auth, "_audit", audit)
    response = TestClient(main.app).post(
        "/api/auth/login",
        json={"email": "Person@Example.com", "password": "a-strong-password"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 200
    assert "__Host-vault_session" in response.headers["set-cookie"]


def test_forgot_password_response_is_generic(monkeypatch):
    _patch_common(monkeypatch)
    calls = []

    async def recover(email):
        calls.append(email)

    monkeypatch.setattr(main.auth, "request_password_recovery", recover)
    response = TestClient(main.app).post(
        "/api/auth/forgot-password",
        json={"email": "person@example.com"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 200
    assert "if an account exists" in response.json()["message"].lower()
    assert calls == ["person@example.com"]


def test_recovery_verification_sets_http_only_recovery_cookie(monkeypatch):
    _patch_common(monkeypatch)

    async def verify(email, code):
        return "short-lived-supabase-recovery-token"

    monkeypatch.setattr(main.auth, "verify_recovery_code", verify)
    response = TestClient(main.app).post(
        "/api/auth/verify-recovery",
        json={"email": "person@example.com", "code": "123456"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "__host-vault_recovery" in cookie
    assert "httponly" in cookie and "secure" in cookie and "max-age=600" in cookie


def test_reset_password_requires_verified_recovery_cookie(monkeypatch):
    _patch_common(monkeypatch)
    client = TestClient(main.app)
    response = client.post(
        "/api/auth/reset-password",
        json={"password": "new-strong-password"},
        headers={"origin": "https://testserver"},
    )
    assert response.status_code == 401


def test_logout_revokes_session_and_clears_cookie(monkeypatch):
    calls = []

    async def same_origin(request):
        return None

    async def revoke(request):
        calls.append("revoked")

    monkeypatch.setattr(main.auth, "require_same_origin", same_origin)
    monkeypatch.setattr(main.auth, "revoke_session", revoke)
    response = TestClient(main.app).post("/api/auth/logout", headers={"origin": "https://testserver"})
    assert response.status_code == 200
    assert calls == ["revoked"]
    assert "__Host-vault_session" in response.headers["set-cookie"]


def test_auth_routes_reject_cross_origin_requests():
    response = TestClient(main.app).post(
        "/api/auth/login",
        json={"email": "person@example.com", "password": "a-strong-password"},
        headers={"origin": "https://attacker.example"},
    )
    assert response.status_code == 403
