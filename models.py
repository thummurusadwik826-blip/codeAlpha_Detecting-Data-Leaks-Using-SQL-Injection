"""
models.py — SecureShield database layer
----------------------------------------
ALL real queries use parameterised ? placeholders.
UNSAFE_demo_lookup() is deliberately vulnerable but operates ONLY on a
disposable in-memory table — never against real user data.
"""

import sqlite3
import os
import secrets
from security import encrypt_data, decrypt_data, log_event

DB_PATH = os.path.join("instance", "secureshield.db")


# ── Connection helper ──────────────────────────────────────────────────────────

def get_db() -> sqlite3.Connection:
    os.makedirs("instance", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ── Schema bootstrap ───────────────────────────────────────────────────────────

def init_db() -> None:
    conn = get_db()
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    NOT NULL UNIQUE,
            password_hash TEXT    NOT NULL,
            email_enc     TEXT    NOT NULL,
            role          TEXT    NOT NULL DEFAULT 'user',
            created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS reset_tokens (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT    NOT NULL UNIQUE,
            expires_at DATETIME NOT NULL,
            used       INTEGER NOT NULL DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()


# ── User helpers ───────────────────────────────────────────────────────────────

def create_user(username: str, password_hash: str, email: str, role: str = "user") -> bool:
    """Insert a new user.  Email is AES-encrypted before storage. Returns success bool."""
    email_enc = encrypt_data(email)
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO users (username, password_hash, email_enc, role) VALUES (?, ?, ?, ?)",
            (username, password_hash, email_enc, role),
        )
        conn.commit()
        conn.close()
        log_event("info", f"USER_CREATED username='{username}' role='{role}'")
        return True
    except sqlite3.IntegrityError:
        return False


def get_user_by_username(username: str) -> sqlite3.Row | None:
    """Fetch user row by username (parameterised)."""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return row


def get_user_by_id(user_id: int) -> sqlite3.Row | None:
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row


def get_all_users() -> list[sqlite3.Row]:
    """Return all users (admin view).  Decrypts email for display."""
    conn = get_db()
    rows = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["email"] = decrypt_data(d["email_enc"])
        except Exception:
            d["email"] = "[decryption error]"
        result.append(d)
    return result


def delete_user(user_id: int) -> bool:
    """Admin-only: hard-delete a user by id."""
    conn = get_db()
    cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    deleted = cur.rowcount > 0
    if deleted:
        log_event("warning", f"ADMIN_DELETE_USER id={user_id}")
    return deleted


def update_password(user_id: int, new_hash: str) -> None:
    conn = get_db()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
    conn.commit()
    conn.close()
    log_event("info", f"PASSWORD_UPDATED user_id={user_id}")


# ── Password-reset tokens ──────────────────────────────────────────────────────

def create_reset_token(user_id: int, ttl_seconds: int = 600) -> str:
    """
    Generate a URL-safe reset token, store its SHA-256 hash, return the raw token.
    TTL default matches the 'password_reset' capability code TTL (600 s).
    """
    raw_token = secrets.token_urlsafe(32)
    token_hash = _sha256(raw_token)
    conn = get_db()
    # Invalidate any previous unused tokens for this user
    conn.execute(
        "UPDATE reset_tokens SET used = 1 WHERE user_id = ? AND used = 0",
        (user_id,),
    )
    conn.execute(
        """INSERT INTO reset_tokens (user_id, token_hash, expires_at)
           VALUES (?, ?, datetime('now', ? || ' seconds'))""",
        (user_id, token_hash, ttl_seconds),
    )
    conn.commit()
    conn.close()
    log_event("info", f"RESET_TOKEN_CREATED user_id={user_id}")
    return raw_token


def consume_reset_token(raw_token: str) -> int | None:
    """
    Validate token (not used, not expired).  Mark as used.
    Returns user_id on success, None otherwise.
    """
    token_hash = _sha256(raw_token)
    conn = get_db()
    row = conn.execute(
        """SELECT id, user_id FROM reset_tokens
           WHERE token_hash = ?
             AND used = 0
             AND expires_at > datetime('now')""",
        (token_hash,),
    ).fetchone()
    if row:
        conn.execute("UPDATE reset_tokens SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()
        conn.close()
        log_event("info", f"RESET_TOKEN_CONSUMED user_id={row['user_id']}")
        return row["user_id"]
    conn.close()
    return None


def _sha256(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()


# ── UNSAFE demo ────────────────────────────────────────────────────────────────
# Runs only on the /demo page against a throwaway in-memory DB.
# PURPOSE: educational contrast.  NEVER used against real data.

def UNSAFE_demo_lookup(username_input: str) -> tuple[list, str, bool]:
    """
    Deliberately vulnerable string-formatted query for demo purposes.
    Returns (rows, query_string, injection_detected).
    """
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE demo_users (
            id       INTEGER PRIMARY KEY,
            username TEXT,
            secret   TEXT
        );
        INSERT INTO demo_users VALUES (1, 'alice', 'ALICE_SECRET_42');
        INSERT INTO demo_users VALUES (2, 'bob',   'BOB_SECRET_99');
        INSERT INTO demo_users VALUES (3, 'carol', 'CAROL_SECRET_77');
    """)

    # ⚠️  INTENTIONALLY UNSAFE — illustrates the attack surface
    query = f"SELECT * FROM demo_users WHERE username = '{username_input}'"
    try:
        rows = conn.execute(query).fetchall()
        rows = [dict(r) for r in rows]
        injection = len(rows) > 1 or (rows and rows[0].get("username") != username_input)
    except sqlite3.OperationalError as exc:
        rows = []
        injection = True
        query += f"  -- ERROR: {exc}"
    conn.close()
    return rows, query, injection
