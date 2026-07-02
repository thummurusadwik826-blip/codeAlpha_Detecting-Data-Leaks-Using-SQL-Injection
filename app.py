"""
app.py — SecureShield Flask application
-----------------------------------------
Routes:
  GET  /                  — landing page
  GET/POST /signup        — registration with server-side password strength check
  GET/POST /login         — login with rate-limit lockout
  GET  /dashboard         — user dashboard (requires view_dashboard capability)
  GET  /demo              — SQL injection demo (unsafe vs safe)
  GET  /logs              — audit log tail
  GET  /admin             — admin panel (requires admin_only capability + admin role)
  POST /admin/delete/<id> — delete a user (admin_only scope)
  GET/POST /forgot        — start forgot-password flow (double-layer protected)
  GET/POST /reset/<token> — complete password reset
"""

import os
import hashlib
from flask import (Flask, render_template, request, session,
                   redirect, url_for, flash, jsonify)

import models
import security
from security import (
    generate_capability_code, verify_capability_code,
    double_layer_check, score_password,
    check_lockout, record_failed_login, record_successful_login,
    log_event,
)

app = Flask(__name__)
# SECRET_KEY must be set in the environment for production (Render → Environment vars)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-change-me")

# Bootstrap DB on first import
with app.app_context():
    models.init_db()


# ── Helpers ────────────────────────────────────────────────────────────────────

def _hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def _get_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")


def _require_login():
    """Redirect to login if no user in session."""
    if "user_id" not in session:
        flash("Please log in first.", "warning")
        return redirect(url_for("login"))
    return None


def _require_admin():
    """Redirect away if user is not an admin."""
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("dashboard"))
    return None


# ── / ──────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ── /signup ────────────────────────────────────────────────────────────────────

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html")

    username = request.form.get("username", "").strip()
    email    = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    ip       = _get_ip()

    # Server-side password strength check
    strength = score_password(password)
    if strength["score"] < 3:
        flash(f"Password too weak ({strength['label']}): " +
              "; ".join(strength["issues"]), "danger")
        return render_template("signup.html",
                               username=username, email=email,
                               strength=strength)

    pw_hash = _hash_password(password)
    ok = models.create_user(username, pw_hash, email)
    if not ok:
        flash("Username already taken.", "danger")
        return render_template("signup.html", username=username, email=email)

    log_event("info", f"SIGNUP username='{username}' ip={ip}")
    flash("Account created — please log in.", "success")
    return redirect(url_for("login"))


# ── /login ─────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    ip       = _get_ip()

    # ① Check lockout BEFORE touching the DB
    locked, secs = check_lockout(session)
    if locked:
        flash(f"Too many failed attempts. Try again in {secs} seconds.", "danger")
        log_event("warning", f"LOGIN_BLOCKED_LOCKOUT user='{username}' ip={ip} secs_left={secs}")
        return render_template("login.html", username=username)

    user = models.get_user_by_username(username)
    if not user or user["password_hash"] != _hash_password(password):
        count = record_failed_login(session, username, ip)
        remaining = security.LOCKOUT_THRESHOLD - count
        if remaining > 0:
            flash(f"Invalid credentials. {remaining} attempt(s) left before lockout.", "danger")
        else:
            flash("Account locked for 5 minutes due to repeated failures.", "danger")
        return render_template("login.html", username=username)

    # ② Success — issue session + capability code
    record_successful_login(session, username, ip)
    session["user_id"]  = user["id"]
    session["username"] = user["username"]
    session["role"]     = user["role"]
    session["cap_view"] = generate_capability_code("view_dashboard")
    if user["role"] == "admin":
        session["cap_admin"] = generate_capability_code("admin_only")

    flash(f"Welcome, {username}!", "success")
    return redirect(url_for("dashboard"))


# ── /logout ────────────────────────────────────────────────────────────────────

@app.route("/logout")
def logout():
    uname = session.get("username", "?")
    session.clear()
    log_event("info", f"LOGOUT username='{uname}'")
    flash("Logged out.", "info")
    return redirect(url_for("index"))


# ── /dashboard ─────────────────────────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    guard = _require_login()
    if guard:
        return guard

    cap = session.get("cap_view", "")
    allowed, reason = double_layer_check(
        user_input=session.get("username", ""),
        capability_token=cap,
        scope="view_dashboard",
        ip=_get_ip(),
        username=session.get("username", "?"),
    )
    if not allowed:
        flash(f"Access denied: {reason}", "danger")
        return redirect(url_for("login"))

    # Refresh the capability code so it doesn't expire mid-session
    session["cap_view"] = generate_capability_code("view_dashboard")
    user = models.get_user_by_id(session["user_id"])
    try:
        email = security.decrypt_data(user["email_enc"])
    except Exception:
        email = "[encrypted]"

    return render_template("dashboard.html",
                           username=session["username"],
                           email=email,
                           role=session["role"])


# ── /demo ──────────────────────────────────────────────────────────────────────

@app.route("/demo", methods=["GET", "POST"])
def demo():
    unsafe_rows, unsafe_query, injection_detected = [], "", False
    safe_rows, safe_query = [], ""
    user_input = ""

    if request.method == "POST":
        user_input = request.form.get("demo_input", "")
        ip = _get_ip()

        # --- UNSAFE path (always runs, purely educational) ---
        unsafe_rows, unsafe_query, injection_detected = models.UNSAFE_demo_lookup(user_input)

        # --- SAFE path: double-layer check first ---
        cap = request.form.get("cap_token", "")
        allowed, reason = double_layer_check(
            user_input=user_input,
            capability_token=cap,
            scope="view_dashboard",
            ip=ip,
            username="demo_user",
        )
        if allowed:
            # Parameterised query — same structure as the unsafe one but safe
            import sqlite3 as _sqlite3
            conn = _sqlite3.connect(":memory:")
            conn.row_factory = _sqlite3.Row
            conn.executescript("""
                CREATE TABLE demo_users (id INTEGER PRIMARY KEY, username TEXT, secret TEXT);
                INSERT INTO demo_users VALUES (1,'alice','ALICE_SECRET_42');
                INSERT INTO demo_users VALUES (2,'bob','BOB_SECRET_99');
                INSERT INTO demo_users VALUES (3,'carol','CAROL_SECRET_77');
            """)
            safe_query = "SELECT * FROM demo_users WHERE username = ?"
            safe_rows = [dict(r) for r in
                         conn.execute(safe_query, (user_input,)).fetchall()]
            conn.close()
            safe_query += f"  -- bound value: '{user_input}'"
        else:
            safe_query = f"[BLOCKED by double-layer: {reason}]"

    # Supply a fresh demo capability code for the form
    demo_cap = generate_capability_code("view_dashboard")
    return render_template(
        "demo.html",
        user_input=user_input,
        unsafe_rows=unsafe_rows,
        unsafe_query=unsafe_query,
        injection_detected=injection_detected,
        safe_rows=safe_rows,
        safe_query=safe_query,
        demo_cap=demo_cap,
    )


# ── /logs ──────────────────────────────────────────────────────────────────────

@app.route("/logs")
def logs():
    guard = _require_login()
    if guard:
        return guard

    log_path = os.path.join("instance", "security_log.txt")
    lines = []
    if os.path.exists(log_path):
        with open(log_path) as fh:
            lines = fh.readlines()[-100:]   # last 100 entries
    return render_template("logs.html", lines=lines)


# ── /admin ─────────────────────────────────────────────────────────────────────

@app.route("/admin")
def admin():
    guard = _require_login()
    if guard:
        return guard
    guard = _require_admin()
    if guard:
        return guard

    cap = session.get("cap_admin", "")
    allowed, reason = double_layer_check(
        user_input=session.get("username", ""),
        capability_token=cap,
        scope="admin_only",
        ip=_get_ip(),
        username=session.get("username", "?"),
    )
    if not allowed:
        flash(f"Admin capability check failed: {reason}", "danger")
        return redirect(url_for("dashboard"))

    # Refresh admin capability
    session["cap_admin"] = generate_capability_code("admin_only")
    users = models.get_all_users()
    return render_template("admin.html", users=users)


@app.route("/admin/delete/<int:uid>", methods=["POST"])
def admin_delete_user(uid: int):
    guard = _require_login()
    if guard:
        return guard
    guard = _require_admin()
    if guard:
        return guard

    cap = session.get("cap_admin", "")
    allowed, reason = double_layer_check(
        user_input=str(uid),       # uid is a plain integer — safe input
        capability_token=cap,
        scope="admin_only",
        ip=_get_ip(),
        username=session.get("username", "?"),
    )
    if not allowed:
        flash(f"Delete blocked: {reason}", "danger")
        return redirect(url_for("admin"))

    # Prevent self-deletion
    if uid == session.get("user_id"):
        flash("You cannot delete your own account.", "warning")
        return redirect(url_for("admin"))

    ok = models.delete_user(uid)
    if ok:
        flash(f"User id={uid} deleted.", "success")
    else:
        flash("User not found.", "warning")

    session["cap_admin"] = generate_capability_code("admin_only")
    return redirect(url_for("admin"))


# ── /forgot — start reset flow ─────────────────────────────────────────────────

@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "GET":
        cap = generate_capability_code("password_reset")
        return render_template("forgot.html", cap=cap)

    username  = request.form.get("username", "").strip()
    cap_token = request.form.get("cap_token", "")
    ip        = _get_ip()

    # Double-layer: validate the username string + capability code
    allowed, reason = double_layer_check(
        user_input=username,
        capability_token=cap_token,
        scope="password_reset",
        ip=ip,
        username=username,
    )
    if not allowed:
        flash(f"Request blocked: {reason}", "danger")
        new_cap = generate_capability_code("password_reset")
        return render_template("forgot.html", cap=new_cap)

    user = models.get_user_by_username(username)
    # Always show the same message to avoid user enumeration
    flash("If that username exists, a reset link has been generated. "
          "Check the Reset Token field below (demo only — normally sent by email).",
          "info")
    reset_url = ""
    if user:
        raw_token = models.create_reset_token(user["id"])
        reset_url = url_for("reset_password", token=raw_token, _external=True)
        log_event("info", f"FORGOT_PASSWORD username='{username}' ip={ip}")

    new_cap = generate_capability_code("password_reset")
    return render_template("forgot.html", cap=new_cap, reset_url=reset_url)


# ── /reset/<token> — complete reset flow ───────────────────────────────────────

@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    if request.method == "GET":
        cap = generate_capability_code("password_reset")
        return render_template("reset.html", token=token, cap=cap)

    new_password = request.form.get("password", "")
    cap_token    = request.form.get("cap_token", "")
    ip           = _get_ip()

    # Double-layer: new password string + capability code
    allowed, reason = double_layer_check(
        user_input=new_password,
        capability_token=cap_token,
        scope="password_reset",
        ip=ip,
        username="reset_flow",
    )
    if not allowed:
        flash(f"Reset blocked: {reason}", "danger")
        new_cap = generate_capability_code("password_reset")
        return render_template("reset.html", token=token, cap=new_cap)

    # Server-side strength check
    strength = score_password(new_password)
    if strength["score"] < 3:
        flash(f"Password too weak ({strength['label']}): " +
              "; ".join(strength["issues"]), "danger")
        new_cap = generate_capability_code("password_reset")
        return render_template("reset.html", token=token, cap=new_cap,
                               strength=strength)

    user_id = models.consume_reset_token(token)
    if user_id is None:
        flash("Reset link is invalid or expired.", "danger")
        return redirect(url_for("forgot"))

    models.update_password(user_id, _hash_password(new_password))
    flash("Password updated — please log in.", "success")
    return redirect(url_for("login"))


# ── /api/password-strength — AJAX endpoint for the strength meter ──────────────

@app.route("/api/password-strength", methods=["POST"])
def api_password_strength():
    pw = request.get_json(force=True).get("password", "")
    return jsonify(score_password(pw))


# ── run ────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True)
