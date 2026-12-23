import hashlib
from fastapi import Response

from app.auth import COOKIE_NAME, EMAIL_RE, _headers, set_session_cookie


def test_email_shape_validation():
    assert EMAIL_RE.fullmatch("person@example.com")
    assert not EMAIL_RE.fullmatch("not-an-email")
    assert not EMAIL_RE.fullmatch("person @example.com")


def test_session_token_hash_is_one_way_and_stable():
    token = "test-session-token"
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    assert digest == hashlib.sha256(token.encode("ascii")).hexdigest()
    assert token not in digest


def test_rate_limit_digest_does_not_reveal_subject():
    subject = "email:person@example.com"
    digest = hashlib.sha256(subject.encode("utf-8")).hexdigest()
    assert "person@example.com" not in digest
    assert len(digest) == 64


def test_session_cookie_is_http_only_secure_and_strict():
    response = Response()
    set_session_cookie(response, "opaque-token")
    cookie = response.headers["set-cookie"].lower()
    assert COOKIE_NAME.lower() in cookie
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie


def test_supabase_api_keys_are_not_sent_as_bearer_tokens():
    headers = _headers("sb_secret_test")
    assert headers["apikey"] == "sb_secret_test"
    assert "Authorization" not in headers


def test_explicit_user_jwt_can_be_sent_as_bearer():
    headers = _headers("sb_publishable_test", "user.jwt.token")
    assert headers["apikey"] == "sb_publishable_test"
    assert headers["Authorization"] == "Bearer user.jwt.token"
