from __future__ import annotations

from webscan_ai.redact import REDACTED, redact


def test_redacts_cookie_and_auth_headers():
    text = (
        "GET / HTTP/1.1\nCookie: session=abc123; theme=dark\nAuthorization: Bearer eyJhbGci.x.y\n"
        "\nHTTP/1.1 200 OK\nset-cookie: session=abc123secret; Path=/; HttpOnly\nX-Api-Key: k-123456"
    )
    out = redact(text)
    assert "abc123" not in out and "eyJhbGci" not in out and "k-123456" not in out
    assert f"Cookie: session={REDACTED}; theme={REDACTED}" in out
    assert f"set-cookie: session={REDACTED}; Path=/; HttpOnly" in out


def test_redacts_secrets_in_bodies():
    body = (
        "APP_ENV=production\nDB_PASSWORD=hunter2-prod\nSTRIPE_SECRET_KEY=sk_live_abcdef\n"
        '{"access_token": "tok_9f8e7d6c", "user": "alice"}\n'
        "aws=AKIAABCDEFGHIJKLMNOP\n"
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    )
    out = redact(body)
    for secret in ("hunter2", "sk_live", "tok_9f8e", "AKIAABCD", "eyJzdWIi", "MIIE"):
        assert secret not in out
    assert "APP_ENV=production" in out
    assert '"user": "alice"' in out


def test_redact_is_idempotent_and_handles_empty():
    once = redact("password=supersecret")
    assert redact(once) == once
    assert redact("") == ""
