import sqlite3
from flask import Flask, request, render_template_string, make_response, abort

app = Flask(__name__)


def init_db():
    conn = sqlite3.connect("test_login.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    # sifreler aciq saxlanilir (hash yoxdur)
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        c.executemany(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            [
                ("admin", "Admin123!", "admin"),
                ("user1", "Pass1234", "user"),
            ],
        )
    conn.commit()
    conn.close()


LOGIN_HTML = """
<!doctype html>
<html>
<head><title>Login Test</title></head>
<body>
  <h2>Daxil ol</h2>
  <form method="POST" action="/login">
    <label>İstifadəçi adı:</label><br>
    <input type="text" name="username"><br><br>
    <label>Şifrə:</label><br>
    <input type="password" name="password"><br><br>
    <button type="submit">Daxil ol</button>
  </form>
  {% if message %}
    <p style="color: {{ color }};">{{ message }}</p>
  {% endif %}
</body>
</html>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(LOGIN_HTML)


@app.route("/login", methods=["POST"])
def login():
    u = request.form.get("username", "")
    p = request.form.get("password", "")

    conn = sqlite3.connect("test_login.db")
    c = conn.cursor()

    # birbasa string formatlama - tehlukelidir
    query = f"SELECT id, username, password, role FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        c.execute(query)
        row = c.fetchone()
        conn.close()

        if row:
            resp = make_response(
                render_template_string(
                    LOGIN_HTML,
                    message=f"Giriş alındı, {row[1]} (rol: {row[3]}).",
                    color="green",
                )
            )
            # cookie-ye hec bir tehlukesizlik parametri qoyulmayib
            resp.set_cookie("session_user", row[1], path="/")
            return resp
        else:
            return render_template_string(
                LOGIN_HTML,
                message="İstifadəçi adı və ya şifrə səhvdir.",
                color="red",
            )
    except sqlite3.Error as e:
        conn.close()
        # xeta mesaji ile birlikde sorgunu da gosterir
        return render_template_string(
            LOGIN_HTML,
            message=f"Baza xətası: {e} | Sorğu: {query}",
            color="orange",
        )


@app.route("/dashboard", methods=["GET"])
def dashboard():
    # Intentionally vulnerable: trusts a client-controlled cookie value.
    username = request.cookies.get("session_user")
    if not username:
        abort(401)
    return f"Xoş gəldiniz, {username}! (unsafe demo dashboard)"


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
