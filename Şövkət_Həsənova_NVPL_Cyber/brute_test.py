import urllib.parse
import urllib.request

URL = "http://127.0.0.1:5000/login"
PASSWORDS = ["111", "222", "333", "Admin123!"]

for i, pw in enumerate(PASSWORDS, start=1):
    data = urllib.parse.urlencode({"username": "admin", "password": pw}).encode("utf-8")
    req = urllib.request.Request(URL, data=data, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            html = resp.read().decode("utf-8")
            ok = "Giriş alındı" in html or "Xoş gəldiniz" in html
            print(f"Cəhd {i} | status: {resp.status} | şifrə: {pw} | uğurlu: {ok}")
    except urllib.error.HTTPError as e:
        print(f"Cəhd {i} | status: {e.code} | şifrə: {pw} | bloklandı")
