"""
security.py — SecureShield security primitives
------------------------------------------------
1. AES-256-CBC encrypt/decrypt for sensitive fields (email, reset tokens)
2. Capability code mechanism: signed HMAC-SHA256 tokens with scope + expiry
3. Double-layer protocol: regex input validation THEN capability code check
4. Rate-limit helpers for failed-login lockout
"""

import os
import re
import hmac
import hashlib
import base64
import time
import logging
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend

# ── Logging ────────────────────────────────────────────────────────────────────
os.makedirs("instance", exist_ok=True)
logging.basicConfig(
    filename="instance/security_log.txt",
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
)
logger = logging.getLogger("secureshield")


def log_event(level: str, message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    entry = f"[{ts}] [{level.upper()}] {message}"
    getattr(logger, level.lower(), logger.info)(message)
    # also append raw so the /logs page can tail the file easily
    with open("instance/security_log.txt", "a") as fh:
        fh.write(entry + "\n")


# ── AES-256-CBC ────────────────────────────────────────────────────────────────
# Key must be exactly 32 bytes.  Pull from env; fall back to a dev-only default.
_AES_KEY_RAW = os.environ.get("AES_SECRET_KEY", "dev-key-32-bytes-padpadpadpadpad")
AES_KEY: bytes = (_AES_KEY_RAW[:32].encode() if isinstance(_AES_KEY_RAW, str)
                  else _AES_KEY_RAW[:32]).ljust(32, b"\x00")


def encrypt_data(plaintext: str) -> str:
    """Return base64(iv + ciphertext) — safe to store in SQLite TEXT column."""
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode()) + padder.finalize()
    cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    return base64.b64encode(iv + ct).decode()


def decrypt_data(token: str) -> str:
    """Inverse of encrypt_data.  Returns original plaintext string."""
    raw = base64.b64decode(token.encode())
    iv, ct = raw[:16], raw[16:]
    cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode()


# ── Capability Codes ───────────────────────────────────────────────────────────
# Valid scopes understood by this app.
VALID_SCOPES = {"view_dashboard", "admin_only", "password_reset"}

_CAP_SECRET = os.environ.get("CAPABILITY_SECRET", "capability-secret-dev-only")

# Default TTL values per scope (seconds).
SCOPE_TTL = {
    "view_dashboard": 3600,
    "admin_only": 900,    # shorter window for privileged actions
    "password_reset": 600,
}


def generate_capability_code(scope: str, ttl: int | None = None) -> str:
    """
    Return a signed capability token: base64( scope|exp|sig )
    where sig = HMAC-SHA256( scope|exp , _CAP_SECRET ).
    """
    if scope not in VALID_SCOPES:
        raise ValueError(f"Unknown scope: {scope}")
    ttl = ttl if ttl is not None else SCOPE_TTL[scope]
    # Subtract 1 so that ttl=0 tokens are already expired at the moment of creation
    exp = int(time.time()) + ttl - (1 if ttl == 0 else 0)
    message = f"{scope}|{exp}"
    sig = hmac.new(_CAP_SECRET.encode(), message.encode(), hashlib.sha256).hexdigest()
    raw = f"{message}|{sig}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def verify_capability_code(token: str, expected_scope: str) -> tuple[bool, str]:
    """
    Returns (ok: bool, reason: str).
    Checks: decodable, correct scope, not expired, valid HMAC.
    """
    try:
        decoded = base64.urlsafe_b64decode(token.encode()).decode()
        parts = decoded.split("|")
        if len(parts) != 3:
            return False, "malformed token"
        scope, exp_str, sig = parts
        if scope != expected_scope:
            return False, f"scope mismatch (got '{scope}', expected '{expected_scope}')"
        if int(exp_str) < int(time.time()):
            return False, "token expired"
        message = f"{scope}|{exp_str}"
        expected_sig = hmac.new(_CAP_SECRET.encode(), message.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "invalid signature"
        return True, "ok"
    except Exception as exc:
        return False, f"verification error: {exc}"


# ── SQL Injection Regex Patterns ───────────────────────────────────────────────
# Layer 1 of the double-layer check.
_SQLI_PATTERNS = [
    r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC|UNION|CAST|CONVERT)\b)",
    r"(--|;|/\*|\*/|xp_)",
    r"(\bOR\b\s+[\w'\"]+\s*=\s*[\w'\"]+)",   # OR 1=1, OR 'a'='a'
    r"(\bAND\b\s+[\w'\"]+\s*=\s*[\w'\"]+)",  # AND 1=1
    r"(\'|\"|`)",                              # bare quotes
    r"(\bWAITFOR\b|\bSLEEP\b|\bBENCHMARK\b)",
    r"(0x[0-9a-fA-F]+)",                       # hex encoding
    r"(\bINFORMATION_SCHEMA\b|\bSYSOBJECTS\b)",
]
_SQLI_RE = re.compile("|".join(_SQLI_PATTERNS), re.IGNORECASE)


def validate_input(value: str) -> tuple[bool, str]:
    """
    Layer 1: regex scan.  Returns (clean: bool, matched_pattern: str).
    """
    m = _SQLI_RE.search(value)
    if m:
        return False, m.group(0)
    return True, ""


# ── Double-Layer Protocol ──────────────────────────────────────────────────────

def double_layer_check(
    user_input: str,
    capability_token: str,
    scope: str,
    ip: str = "unknown",
    username: str = "unknown",
) -> tuple[bool, str]:
    """
    Layer 1 — validate input against SQL injection patterns.
    Layer 2 — verify capability code scope/expiry/signature.
    Both must pass.  Every attempt (pass or fail) is written to the audit log.
    Returns (allowed: bool, reason: str).
    """
    clean, pattern = validate_input(user_input)
    if not clean:
        msg = (f"DOUBLE_LAYER BLOCKED [Layer 1] user='{username}' ip={ip} "
               f"input='{user_input[:80]}' matched='{pattern}'")
        log_event("warning", msg)
        return False, f"Input blocked — SQL pattern detected: '{pattern}'"

    ok, reason = verify_capability_code(capability_token, scope)
    if not ok:
        msg = (f"DOUBLE_LAYER BLOCKED [Layer 2] user='{username}' ip={ip} "
               f"scope='{scope}' reason='{reason}'")
        log_event("warning", msg)
        return False, f"Capability check failed: {reason}"

    log_event("info", f"DOUBLE_LAYER PASSED user='{username}' ip={ip} scope='{scope}'")
    return True, "ok"


# ── Password Strength (server-side) ───────────────────────────────────────────

def score_password(password: str) -> dict:
    """
    Returns { score: 0-4, label: str, issues: [str] }
    score 0-1 = weak, 2 = fair, 3 = good, 4 = strong
    """
    issues = []
    score = 0

    if len(password) >= 8:
        score += 1
    else:
        issues.append("At least 8 characters required")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        issues.append("Add an uppercase letter")

    if re.search(r"[0-9]", password):
        score += 1
    else:
        issues.append("Add a number")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        issues.append("Add a special character (!@#$…)")

    labels = {0: "Very Weak", 1: "Weak", 2: "Fair", 3: "Good", 4: "Strong"}
    return {"score": score, "label": labels[score], "issues": issues}


# ── Rate-Limit / Login Lockout ─────────────────────────────────────────────────
# Stored entirely in the Flask session — no extra DB table needed.
# Keys used in session:
#   "failed_logins"      : int  — consecutive failure count
#   "lockout_until"      : float — epoch timestamp when lockout expires (or 0)

LOCKOUT_THRESHOLD = 5          # failures before lockout
LOCKOUT_DURATION  = 300        # seconds (5 min)


def check_lockout(session: dict) -> tuple[bool, int]:
    """
    Returns (locked: bool, seconds_remaining: int).
    Call this BEFORE processing a login attempt.
    """
    until = session.get("lockout_until", 0)
    if until and time.time() < until:
        remaining = int(until - time.time())
        return True, remaining
    return False, 0


def record_failed_login(session: dict, username: str, ip: str) -> int:
    """
    Increment failure counter.  If threshold reached, set lockout.
    Returns current failure count (for UI feedback).
    """
    # Clear stale lockout first
    if session.get("lockout_until", 0) and time.time() >= session["lockout_until"]:
        session["failed_logins"] = 0
        session["lockout_until"] = 0

    count = session.get("failed_logins", 0) + 1
    session["failed_logins"] = count

    if count >= LOCKOUT_THRESHOLD:
        session["lockout_until"] = time.time() + LOCKOUT_DURATION
        log_event(
            "warning",
            f"RATE_LIMIT LOCKOUT triggered for user='{username}' ip={ip} "
            f"after {count} failed attempts — locked {LOCKOUT_DURATION}s",
        )
    else:
        log_event(
            "warning",
            f"FAILED_LOGIN attempt {count}/{LOCKOUT_THRESHOLD} "
            f"user='{username}' ip={ip}",
        )
    return count


def record_successful_login(session: dict, username: str, ip: str) -> None:
    """Reset counters on successful auth."""
    session["failed_logins"] = 0
    session["lockout_until"] = 0
    log_event("info", f"SUCCESSFUL_LOGIN user='{username}' ip={ip}")
