"""Safer demonstration login app. For local educational use only."""
import os
import sqlite3
import time
from collections import defaultdict

import bcrypt
from flask import Flask, abort, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    # Local lab fallback only. Set a long random SECRET_KEY in real deployments.
    secret_key = "LOCAL-LAB-ONLY-change-this-secret-key-before-deployment"
app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)

DB_PATH = os.environ.get("SECURE_DB", "secure_login.db")
WINDOW_SECONDS = 60
MAX_PER_ACCOUNT_IP = 10
MAX_PER_IP = 30
failed_by_account_ip = defaultdict(list)
failed_by_ip = defaultdict(list)

# A valid bcrypt hash used to make unknown-user checks take a similar path.
DUMMY_HASH = bcrypt.hashpw(b"not-the-user-password", bcrypt.gensalt())

LOGIN_HTML = """<!doctype html><html><head><title>Login (Fixed)</title></head><body>
<h2>Daxil ol</h2><form method="POST" action="/login">
<label>İstifadəçi adı:</label><br><input name="username" required><br><br>
<label>Şifrə:</label><br><input type="password" name="password" required><br><br>
<button type="submit">Daxil ol</button></form>
{% if message %}<p style="color:{{ color }}">{{ message }}</p>{% endif %}</body></html>"""


def connect_db():
    return sqlite3.connect(DB_PATH)


def init_db():
    with connect_db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pw_hash BLOB NOT NULL,
            role TEXT NOT NULL)""")
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            users = [
                ("admin", bcrypt.hashpw(b"Admin123!", bcrypt.gensalt()), "admin"),
                ("user1", bcrypt.hashpw(b"Pass1234", bcrypt.gensalt()), "user"),
            ]
            conn.executemany("INSERT INTO users(username,pw_hash,role) VALUES(?,?,?)", users)


def _recent(items):
    cutoff = time.time() - WINDOW_SECONDS
    return [stamp for stamp in items if stamp > cutoff]


def is_rate_limited(ip, username):
    failed_by_account_ip[(ip, username)] = _recent(failed_by_account_ip[(ip, username)])
    failed_by_ip[ip] = _recent(failed_by_ip[ip])
    return (len(failed_by_account_ip[(ip, username)]) >= MAX_PER_ACCOUNT_IP
            or len(failed_by_ip[ip]) >= MAX_PER_IP)


def record_failure(ip, username):
    now = time.time()
    failed_by_account_ip[(ip, username)].append(now)
    failed_by_ip[ip].append(now)


@app.get("/")
def index():
    return render_template_string(LOGIN_HTML)


@app.post("/login")
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    ip = request.remote_addr or "unknown"

    # bcrypt only accepts up to 72 input bytes. Reject longer values cleanly.
    if len(password.encode("utf-8")) > 72:
        return render_template_string(LOGIN_HTML, message="İstifadəçi adı və ya şifrə yanlışdır.", color="red"), 401

    if is_rate_limited(ip, username.lower()):
        return render_template_string(LOGIN_HTML,
            message="Çox sayda uğursuz cəhd oldu. Bir az sonra yenidən yoxlayın.", color="red"), 429

    try:
        with connect_db() as conn:
            row = conn.execute(
                "SELECT id, username, pw_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
    except sqlite3.Error:
        app.logger.exception("Database error during login")
        return render_template_string(LOGIN_HTML,
            message="Sistemdə xəta baş verdi. Zəhmət olmasa, sonra yenidən cəhd edin.", color="orange"), 500

    candidate_hash = row[2] if row else DUMMY_HASH
    valid_password = bcrypt.checkpw(password.encode("utf-8"), candidate_hash)
    if row and valid_password:
        failed_by_account_ip.pop((ip, username.lower()), None)
        session.clear()
        session.permanent = True
        session["user_id"] = row[0]
        session["username"] = row[1]
        session["role"] = row[3]
        return redirect(url_for("dashboard"))

    record_failure(ip, username.lower())
    return render_template_string(LOGIN_HTML,
        message="İstifadəçi adı və ya şifrə yanlışdır.", color="red"), 401


@app.get("/dashboard")
def dashboard():
    if not session.get("user_id"):
        abort(401)
    return f"Xoş gəldiniz, {session['username']}! Rol: {session['role']}"


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
