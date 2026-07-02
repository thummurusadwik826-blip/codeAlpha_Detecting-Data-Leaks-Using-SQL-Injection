"""
tests/test_security.py — SecureShield pytest suite
----------------------------------------------------
Covers:
  1. SQL injection payloads blocked by validate_input (Layer 1)
  2. Clean inputs pass Layer 1
  3. AES-256-CBC encrypt/decrypt round-trips
  4. AES key-isolation (different keys produce different ciphertext)
  5. Capability code — happy path (all scopes)
  6. Capability code — expiry (TTL=0)
  7. Capability code — scope mismatch
  8. Capability code — signature tampering
  9. Capability code — malformed token
 10. Double-layer check — blocked by Layer 1 (bad input)
 11. Double-layer check — blocked by Layer 2 (bad token)
 12. Double-layer check — passes both layers
 13. Password strength scoring
 14. Rate-limit lockout logic
 15. Flask integration — /signup, /login, /demo, /forgot routes
"""

import time
import base64
import os
import sys
import pytest

# ── Make the project root importable ─────────────────────────────────────────
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import security
from security import (
    encrypt_data, decrypt_data,
    generate_capability_code, verify_capability_code,
    validate_input, double_layer_check,
    score_password,
    check_lockout, record_failed_login, record_successful_login,
    LOCKOUT_THRESHOLD, LOCKOUT_DURATION,
)


# ══════════════════════════════════════════════════════════════════════════════
# 1 + 2 — validate_input (Layer 1 regex)
# ══════════════════════════════════════════════════════════════════════════════

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "admin'--",
    "1; DROP TABLE users--",
    "' UNION SELECT username, password FROM users--",
    "1 AND 1=1",
    "' OR 'a'='a",
    "'; EXEC xp_cmdshell('dir')--",
    "1 WAITFOR DELAY '0:0:5'--",
    "1 OR SLEEP(5)--",
    "0x61646d696e",                          # hex-encoded "admin"
    "' AND 1=CONVERT(int, (SELECT TOP 1 username FROM users))--",
    "/*comment*/",
    "'; SELECT * FROM INFORMATION_SCHEMA.TABLES--",
]

CLEAN_INPUTS = [
    "alice",
    "bob_99",
    "user.name",
    "John Smith",
    "valid-username",
    "123456",
]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sqli_payloads_blocked(payload):
    clean, matched = validate_input(payload)
    assert not clean, f"Expected '{payload}' to be blocked, but it passed (matched='{matched}')"
    assert matched != "", "Matched pattern string should not be empty"


@pytest.mark.parametrize("value", CLEAN_INPUTS)
def test_clean_inputs_pass(value):
    clean, matched = validate_input(value)
    assert clean, f"Expected '{value}' to pass, but it was blocked (matched='{matched}')"


# ══════════════════════════════════════════════════════════════════════════════
# 3 + 4 — AES-256-CBC encrypt / decrypt
# ══════════════════════════════════════════════════════════════════════════════

PLAINTEXT_SAMPLES = [
    "alice@example.com",
    "test+address@sub.domain.co.uk",
    "short",
    "a" * 200,           # longer than one AES block
    "unicode: café ☕",
]


@pytest.mark.parametrize("plaintext", PLAINTEXT_SAMPLES)
def test_aes_round_trip(plaintext):
    ciphertext = encrypt_data(plaintext)
    assert ciphertext != plaintext
    assert decrypt_data(ciphertext) == plaintext


def test_aes_different_ivs():
    """Two encryptions of the same value must produce different ciphertext (random IV)."""
    ct1 = encrypt_data("same-value")
    ct2 = encrypt_data("same-value")
    assert ct1 != ct2


def test_aes_tampered_ciphertext_raises():
    """Corrupting the ciphertext must raise an error, not silently return garbage."""
    ct = encrypt_data("integrity-check")
    corrupted = ct[:-4] + "XXXX"
    with pytest.raises(Exception):
        decrypt_data(corrupted)


# ══════════════════════════════════════════════════════════════════════════════
# 5–9 — Capability codes
# ══════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("scope", security.VALID_SCOPES)
def test_capability_happy_path(scope):
    token = generate_capability_code(scope)
    ok, reason = verify_capability_code(token, scope)
    assert ok, f"Expected valid token for scope '{scope}' to pass, got: {reason}"


def test_capability_expired():
    """A token with TTL=0 should be expired immediately."""
    token = generate_capability_code("view_dashboard", ttl=0)
    time.sleep(0.05)   # tiny sleep to ensure clock has ticked
    ok, reason = verify_capability_code(token, "view_dashboard")
    assert not ok
    assert "expired" in reason


def test_capability_scope_mismatch():
    token = generate_capability_code("view_dashboard")
    ok, reason = verify_capability_code(token, "admin_only")
    assert not ok
    assert "scope mismatch" in reason


def test_capability_tampered_signature():
    token = generate_capability_code("view_dashboard")
    decoded = base64.urlsafe_b64decode(token.encode()).decode()
    parts = decoded.split("|")
    parts[2] = "deadbeef" * 8          # replace HMAC with garbage
    tampered = base64.urlsafe_b64encode("|".join(parts).encode()).decode()
    ok, reason = verify_capability_code(tampered, "view_dashboard")
    assert not ok
    assert "signature" in reason


def test_capability_malformed_token():
    ok, reason = verify_capability_code("not-a-real-token", "view_dashboard")
    assert not ok


def test_capability_unknown_scope_raises():
    with pytest.raises(ValueError):
        generate_capability_code("nonexistent_scope")


# ══════════════════════════════════════════════════════════════════════════════
# 10–12 — Double-layer check
# ══════════════════════════════════════════════════════════════════════════════

def test_double_layer_blocked_layer1():
    """SQL injection payload in user_input must block at Layer 1."""
    token = generate_capability_code("view_dashboard")
    ok, reason = double_layer_check("' OR 1=1--", token, "view_dashboard")
    assert not ok
    assert "Layer 1" in reason or "SQL pattern" in reason.lower() or "blocked" in reason.lower()


def test_double_layer_blocked_layer2_bad_token():
    """Clean input but bad capability token must block at Layer 2."""
    ok, reason = double_layer_check("alice", "garbage-token", "view_dashboard")
    assert not ok


def test_double_layer_blocked_layer2_wrong_scope():
    """Token signed for wrong scope must fail Layer 2."""
    token = generate_capability_code("admin_only")
    ok, reason = double_layer_check("alice", token, "view_dashboard")
    assert not ok


def test_double_layer_passes():
    """Valid input + valid token + correct scope must pass."""
    token = generate_capability_code("view_dashboard")
    ok, reason = double_layer_check("alice", token, "view_dashboard")
    assert ok
    assert reason == "ok"


# ══════════════════════════════════════════════════════════════════════════════
# 13 — Password strength
# ══════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("pw, expected_score", [
    ("abc",         0),   # too short, no uppercase, no digit, no special
    ("password",    1),   # 8+ chars only
    ("Password",    2),   # 8+ chars + uppercase
    ("Password1",   3),   # 8+ chars + uppercase + digit
    ("Password1!",  4),   # all four criteria
])
def test_password_strength_score(pw, expected_score):
    result = score_password(pw)
    assert result["score"] == expected_score, (
        f"'{pw}': expected score {expected_score}, got {result['score']} ({result['label']})"
    )


def test_password_strength_issues_listed():
    result = score_password("abc")
    assert len(result["issues"]) > 0
    assert result["label"] == "Very Weak"


def test_password_strength_strong_no_issues():
    result = score_password("Str0ng!PW")
    assert result["score"] == 4
    assert result["issues"] == []


# ══════════════════════════════════════════════════════════════════════════════
# 14 — Rate-limit / lockout helpers
# ══════════════════════════════════════════════════════════════════════════════

def _fresh_session():
    return {}


def test_lockout_not_triggered_below_threshold():
    sess = _fresh_session()
    for _ in range(LOCKOUT_THRESHOLD - 1):
        record_failed_login(sess, "user", "127.0.0.1")
    locked, secs = check_lockout(sess)
    assert not locked


def test_lockout_triggered_at_threshold():
    sess = _fresh_session()
    for _ in range(LOCKOUT_THRESHOLD):
        record_failed_login(sess, "user", "127.0.0.1")
    locked, secs = check_lockout(sess)
    assert locked
    assert secs > 0


def test_lockout_reset_on_success():
    sess = _fresh_session()
    for _ in range(LOCKOUT_THRESHOLD):
        record_failed_login(sess, "user", "127.0.0.1")
    record_successful_login(sess, "user", "127.0.0.1")
    locked, _ = check_lockout(sess)
    assert not locked
    assert sess.get("failed_logins") == 0


def test_lockout_expired_clears_on_next_attempt(monkeypatch):
    """Simulate lockout period having passed — next failure resets the counter."""
    sess = _fresh_session()
    # Force into locked state with an already-past expiry
    sess["failed_logins"] = LOCKOUT_THRESHOLD
    sess["lockout_until"] = time.time() - 1   # expired 1 second ago

    locked, _ = check_lockout(sess)
    assert not locked   # expired lock should not block

    # First failure after expiry should reset counter to 1, not raise to LOCKOUT_THRESHOLD+1
    count = record_failed_login(sess, "user", "127.0.0.1")
    assert count == 1


# ══════════════════════════════════════════════════════════════════════════════
# 15 — Flask integration (thin smoke tests)
# ══════════════════════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """Flask test client with an isolated temp instance directory."""
    tmp = tmp_path_factory.mktemp("instance")
    # Override instance path before importing app
    os.environ["FLASK_TESTING"] = "1"

    import app as flask_app
    flask_app.app.config.update({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "WTF_CSRF_ENABLED": False,
    })
    # Point DB to temp dir
    import models as m
    m.DB_PATH = str(tmp / "test.db")
    m.init_db()

    with flask_app.app.test_client() as c:
        yield c


def test_index_page(client):
    rv = client.get("/")
    assert rv.status_code == 200
    assert b"SecureShield" in rv.data


def test_signup_and_login(client):
    # Signup
    rv = client.post("/signup", data={
        "username": "testuser",
        "email": "test@example.com",
        "password": "Secure1!",
    }, follow_redirects=True)
    assert rv.status_code == 200

    # Login
    rv = client.post("/login", data={
        "username": "testuser",
        "password": "Secure1!",
    }, follow_redirects=True)
    assert rv.status_code == 200
    assert b"Welcome" in rv.data or b"dashboard" in rv.data.lower()


def test_login_wrong_password_increments_counter(client):
    # Register a fresh user first
    client.post("/signup", data={
        "username": "ratelimituser",
        "email": "rl@example.com",
        "password": "Secure1!",
    })
    with client.session_transaction() as sess:
        sess.clear()

    rv = client.post("/login", data={
        "username": "ratelimituser",
        "password": "wrongpass",
    }, follow_redirects=True)
    assert rv.status_code == 200
    assert b"attempt" in rv.data.lower() or b"invalid" in rv.data.lower()


def test_demo_page_loads(client):
    rv = client.get("/demo")
    assert rv.status_code == 200
    # The word "UNSAFE" appears in the panel heading and JS; check for the page title instead
    assert b"SQL Injection Demo" in rv.data


def test_demo_sqli_payload_blocked(client):
    """Submitting an SQL injection payload via the demo form should show it blocked."""
    from security import generate_capability_code
    cap = generate_capability_code("view_dashboard")
    rv = client.post("/demo", data={
        "demo_input": "' OR '1'='1",
        "cap_token": cap,
    })
    assert rv.status_code == 200
    assert b"BLOCKED" in rv.data or b"blocked" in rv.data.lower()


def test_forgot_page_loads(client):
    rv = client.get("/forgot")
    assert rv.status_code == 200
    assert b"Forgot" in rv.data or b"Reset" in rv.data


def test_weak_password_rejected_at_signup(client):
    rv = client.post("/signup", data={
        "username": "weakpwuser",
        "email": "weak@example.com",
        "password": "abc",     # score = 0
    }, follow_redirects=True)
    assert rv.status_code == 200
    assert b"weak" in rv.data.lower() or b"strength" in rv.data.lower()


def test_password_strength_api(client):
    rv = client.post("/api/password-strength",
                     json={"password": "Password1!"})
    assert rv.status_code == 200
    data = rv.get_json()
    assert data["score"] == 4
    assert data["label"] == "Strong"
