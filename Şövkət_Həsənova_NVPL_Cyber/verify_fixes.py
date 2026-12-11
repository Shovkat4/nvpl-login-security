"""Run 22 local regression checks: python verify_fixes.py"""
import os
import tempfile
import vulnerable_login as vulnerable
import secure_login as secure

results = []
def check(name, condition):
    results.append((name, bool(condition)))

with tempfile.TemporaryDirectory() as tmp:
    previous = os.getcwd()
    os.chdir(tmp)
    try:
        vulnerable.init_db()
        secure.DB_PATH = os.path.join(tmp, "secure.db")
        secure.failed_by_account_ip.clear()
        secure.failed_by_ip.clear()
        secure.init_db()
        vc = vulnerable.app.test_client()
        sc = secure.app.test_client()

        check("V1 vulnerable login page", vc.get("/").status_code == 200)
        sqli = vc.post("/login", data={"username": "admin' --", "password": "x"})
        check("V2 SQL injection bypass", sqli.status_code == 200 and "Giriş alındı".encode() in sqli.data)
        check("V3 plaintext password stored", b"Admin123!" in open("test_login.db", "rb").read())
        check("V4 insecure cookie issued", "session_user=admin" in sqli.headers.get("Set-Cookie", ""))
        check("V5 forged cookie opens dashboard", vc.get("/dashboard", headers={"Cookie":"session_user=admin"}).status_code == 200)
        error = vc.post("/login", data={"username":"'", "password":"x"})
        check("V6 verbose SQL error exposed", b"Sorqu:" in error.data or "Sorğu:".encode() in error.data)

        check("S1 secure login page", sc.get("/").status_code == 200)
        check("S2 SQL injection rejected", sc.post("/login", data={"username":"admin' --", "password":"x"}).status_code == 401)
        secure_bytes = open(secure.DB_PATH, "rb").read()
        check("S3 plaintext password absent", b"Admin123!" not in secure_bytes)
        check("S4 bcrypt hash stored", b"$2b$" in secure_bytes or b"$2a$" in secure_bytes)
        success = sc.post("/login", data={"username":"admin", "password":"Admin123!"})
        check("S5 valid login succeeds", success.status_code == 302)
        cookie = success.headers.get("Set-Cookie", "")
        check("S6 HttpOnly session cookie", "HttpOnly" in cookie)
        check("S7 SameSite session cookie", "SameSite=Lax" in cookie)
        check("S8 signed Flask session cookie", "session=" in cookie and "session_user=" not in cookie)
        check("S9 authenticated dashboard access", sc.get("/dashboard").status_code == 200)
        fresh = secure.app.test_client()
        check("S10 legacy forged cookie rejected", fresh.get("/dashboard", headers={"Cookie":"session_user=admin"}).status_code == 401)
        forged = secure.app.test_client()
        forged.set_cookie("session", "forged.invalid.signature")
        check("S11 forged session rejected", forged.get("/dashboard").status_code == 401)
        sc.post("/logout")
        check("S12 logout clears session", sc.get("/dashboard").status_code == 401)
        check("S13 oversized password handled safely", sc.post("/login", data={"username":"admin", "password":"x"*100}).status_code == 401)
        generic = sc.post("/login", data={"username":"'", "password":"x"})
        check("S14 generic error response", b"SELECT" not in generic.data and b"Traceback" not in generic.data)
        check("S15 unknown account response is generic", "İstifadəçi adı və ya şifrə yanlışdır".encode() in sc.post("/login", data={"username":"nobody", "password":"bad"}).data)
        secure.failed_by_account_ip.clear(); secure.failed_by_ip.clear()
        statuses = [sc.post("/login", data={"username":"user1", "password":"bad"}).status_code for _ in range(11)]
        check("S16 per-account/IP limit", statuses == [401]*10 + [429])
        secure.failed_by_account_ip.clear(); secure.failed_by_ip.clear()
        statuses = [sc.post("/login", data={"username":f"unknown{i}", "password":"bad"}).status_code for i in range(31)]
        check("S17 per-IP limit across usernames", statuses == [401]*30 + [429])
        source = open(secure.__file__, encoding="utf-8").read()
        check("S18 parameterized SQL present", "username = ?" in source)
        check("S19 legacy session cookie removed", "session_user" not in source)
        check("S20 protected dashboard implemented", "def dashboard()" in source and "session.get(\"user_id\")" in source)
        check("S21 debug disabled", "debug=False" in source)
        check("S22 HTTPS Secure-cookie option documented in code", "COOKIE_SECURE" in source)
    finally:
        os.chdir(previous)

for name, passed in results:
    print(f"{'PASS' if passed else 'FAIL'} | {name}")
passed_count = sum(passed for _, passed in results)
print(f"\nNəticə: {passed_count}/{len(results)} yoxlama uğurlu")
if passed_count != len(results):
    raise SystemExit(1)
