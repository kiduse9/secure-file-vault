from fastapi.testclient import TestClient

from app import main


def test_request_code_endpoint_calls_auth_and_returns_generic_message(monkeypatch):
    calls = []

    async def same_origin(request):
        return None

    async def consume(subject, action, limit, seconds):
        calls.append((subject, action, limit, seconds))
        return True

    async def send(email):
        calls.append(("send", email))

    monkeypatch.setattr(main.auth, "require_same_origin", same_origin)
    monkeypatch.setattr(main.auth, "_consume_limit", consume)
    monkeypatch.setattr(main.auth, "request_email_code", send)

    response = TestClient(main.app).post(
        "/api/auth/request-code",
        json={"email": " Person@Example.com "},
        headers={"origin": "https://testserver"},
    )

    assert response.status_code == 200
    assert "sent" in response.json()["message"].lower()
    assert ("send", "person@example.com") in calls


def test_verify_endpoint_sets_secure_session_cookie(monkeypatch):
    async def same_origin(request):
        return None

    async def consume(subject, action, limit, seconds):
        return True

    async def verify(email, code):
        assert email == "person@example.com"
        assert code == "123456"
        return "user-uuid", email

    async def create_session(user_id):
        assert user_id == "user-uuid"
        return "opaque-session-token"

    async def audit(user_id, event, request):
        return None

    monkeypatch.setattr(main.auth, "require_same_origin", same_origin)
    monkeypatch.setattr(main.auth, "_consume_limit", consume)
    monkeypatch.setattr(main.auth, "verify_email_code", verify)
    monkeypatch.setattr(main.auth, "create_session", create_session)
    monkeypatch.setattr(main.auth, "_audit", audit)

    response = TestClient(main.app).post(
        "/api/auth/verify",
        json={"email": "Person@Example.com", "code": "123456"},
        headers={"origin": "https://testserver"},
    )

    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "__host-vault_session" in cookie
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie


def test_logout_revokes_session_and_clears_cookie(monkeypatch):
    calls = []

    async def same_origin(request):
        return None

    async def revoke(request):
        calls.append("revoked")

    monkeypatch.setattr(main.auth, "require_same_origin", same_origin)
    monkeypatch.setattr(main.auth, "revoke_session", revoke)

    response = TestClient(main.app).post(
        "/api/auth/logout",
        headers={"origin": "https://testserver"},
    )

    assert response.status_code == 200
    assert calls == ["revoked"]
    assert "__Host-vault_session" in response.headers["set-cookie"]


def test_auth_routes_reject_cross_origin_requests():
    response = TestClient(main.app).post(
        "/api/auth/request-code",
        json={"email": "person@example.com"},
        headers={"origin": "https://attacker.example"},
    )
    assert response.status_code == 403
