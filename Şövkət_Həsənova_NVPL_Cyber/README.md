# Login Security Review — NV ProjectLab (NVPL-CY-01)

**Hazırladı:** Şövkət Həsənova  
**Məqsəd:** Login sistemində zəiflikləri müəyyən etmək, risklərini qiymətləndirmək və düzəlişləri lokal lab mühitində yoxlamaq.

> **Etik qeyd:** Bütün yoxlamalar yalnız `127.0.0.1` üzərindəki öz lab tətbiqimdə aparılmalıdır. İcazəsiz real sistemlərdə test aparılmamalıdır.

## 1. Test mühiti

- Python 3, Flask, SQLite, bcrypt
- Zəif tətbiq: `vulnerable_login.py` — `http://127.0.0.1:5000`
- Düzəldilmiş tətbiq: `secure_login.py` — `http://127.0.0.1:5001`
- Əlavə yoxlama: `brute_test.py`
- Avtomatlaşdırılmış regressiya yoxlamaları: `verify_fixes.py`
- Sübutlar: `screenshots/`

Quraşdırma və işə salma:

```bash
pip install -r requirements.txt
python vulnerable_login.py
# ayrıca terminalda:
python secure_login.py
# hər iki tətbiq işləyərkən, üçüncü terminalda:
python verify_fixes.py
```

Test hesabları yalnız lokal demo üçündür: `admin / Admin123!` və `user1 / Pass1234`.

## 2. Tapılmış zəifliklər

| # | Zəiflik | Risk | CVSS (ilkin) | OWASP Top 10 (2021) |
|---|---|---|---:|---|
| 1 | SQL Injection | Critical | 9.8 | A03 – Injection |
| 2 | Şifrələrin plain-text saxlanılması | High | 7.5 | A02 – Cryptographic Failures |
| 3 | Brute-force üçün rate limit olmaması | Medium | 6.5 | A07 – Identification and Authentication Failures |
| 4 | Təhlükəsiz olmayan cookie parametrləri | Medium | 5.4 | A05 – Security Misconfiguration |
| 5 | Ətraflı xəta mesajlarının istifadəçiyə göstərilməsi | Low | 3.7 | A05 – Security Misconfiguration |
| 6 | Saxta session cookie ilə istifadəçi təqlidi | Critical | 9.1 | A07 – Identification and Authentication Failures |

**CVSS qeydi:** Cədvəldəki ballar ilkin təxmini qiymətləndirmələrdir, rəsmi CVSS kalkulyatoru ilə təsdiqlənmiş nəticə kimi qəbul edilməməlidir. Real bal tətbiqin əlçatanlığına, tələb olunan imtiyazlara və mümkün təsirə görə dəyişə bilər.

### 2.1 SQL Injection — Critical

**Yer:** `POST /login`, `username` parametrı.  
Zəif versiyada istifadəçi input-u f-string vasitəsilə SQL sorğusuna birbaşa birləşdirilir. Lokal lab-da `admin' --` payload-u ilə şifrə yoxlamasını keçmək mümkün oldu.

**Düzəliş:** `secure_login.py` parametrli sorğudan istifadə edir:

```python
row = conn.execute(
    "SELECT id, username, pw_hash, role FROM users WHERE username = ?",
    (username,),
).fetchone()
```

**Sübut:** **Sübut:**

![SQLi giriş](screenshots/01a_sqli_input.png)

![SQLi nəticə](screenshots/01b_sqli_bypass.png).

### 2.2 Plain-text password storage — High

Zəif versiyanın `users` cədvəlində şifrələr açıq mətn şəklində saxlanılır. Verilənlər bazası ələ keçirilərsə, istifadəçilərin şifrələri birbaşa oxuna bilər.

**Düzəliş:** Secure versiya şifrələri bcrypt ilə hash edir və giriş zamanı `bcrypt.checkpw()` ilə yoxlayır. Hash-lər üçün hər istifadəçiyə ayrıca salt yaradılır.

**Sübut:** **Sübut:**

![Plain-text şifrələr](screenshots/02_plaintext_db.png).

### 2.3 Brute-force / Missing rate limiting — Medium

Zəif versiyada uğursuz giriş cəhdlərinin sayı məhdudlaşdırılmır. `brute_test.py` lokal zəif tətbiqə ardıcıl giriş cəhdləri göndərmək üçün istifadə olunur.

**Düzəliş:** Secure versiyada 60 saniyəlik pəncərə tətbiq edilir:
- Eyni IP + username kombinasiyası üçün maksimum 10 uğursuz cəhd.
- Eyni IP-dən bütün username-lər üzrə maksimum 30 uğursuz cəhd.
- Limit keçildikdə HTTP `429` qaytarılır.

**Sübut:** **Sübut:**

![Rate limit yoxlaması](screenshots/03_no_rate_limit.png).

### 2.4 Insecure cookie configuration — Medium

Zəif versiya `session_user` cookie-sini `HttpOnly`, `Secure` və `SameSite` atributları olmadan yaradır.

**Düzəliş:** Secure versiya Flask-ın imzalanmış session cookie-sindən istifadə edir və aşağıdakı parametrləri tətbiq edir:
- `HttpOnly=True`
- `SameSite=Lax`
- `Secure=True` yalnız HTTPS mühitində aktivləşdirilə bilər (`COOKIE_SECURE=1`).

**Sübut:** ![Cookie testi](screenshots/04_insecure_cookie.png).

### 2.5 Verbose error messages — Low

Zəif versiyada SQL xətası və sorğunun mətni istifadəçiyə qaytarılır. Bu, daxili struktur barədə məlumat sızdıra bilər.

**Düzəliş:** Secure versiya istifadəçiyə ümumi xəta mesajı göstərir, texniki detalı isə server loguna yazır.

**Sübut:** !![Verbose error giriş](screenshots/05a_verbose_error_input.png)

![Verbose error nəticə](screenshots/05b_verbose_error.png) .

### 2.6 Session manipulation — Critical

Zəif versiyada `/dashboard` endpoint-i `session_user` cookie-sinin dəyərinə etibar edir. İstifadəçi `session_user=admin` cookie-sini özü yaradaraq demo dashboard-a daxil ola bilir.

**Düzəliş:** Secure versiyada Flask session istifadə olunur. Session məlumatı `SECRET_KEY` ilə imzalanır; dashboard `user_id` session dəyəri olmadıqda HTTP `401` qaytarır. Köhnə `session_user` cookie-si autentifikasiya üçün qəbul edilmir.

**Vacib konfiqurasiya:** Lokal demo üçün kodda ehtiyat `SECRET_KEY` var. Real istifadədə mütləq güclü, təsadüfi açar `SECRET_KEY` environment variable vasitəsilə verilməlidir. Açarı kodda saxlamaq və ya paylaşmaq olmaz.

## 3. Düzəlişlərin yoxlanılması

`verify_fixes.py` lokal Flask test client vasitəsilə zəif və düzəldilmiş tətbiqlər üçün 22 regressiya yoxlaması aparır. Yoxlamalara SQLi, plain-text password, cookie atributları, imzalanmış session, dashboard icazəsi, logout, uzun şifrə və iki səviyyəli rate limit daxildir.

```bash
python verify_fixes.py
```

Skript hər yoxlamanı `PASS` və ya `FAIL` kimi göstərir və yekunda faktiki nəticəni çap edir. **Nəticə yalnız skript həmin mühitdə işə salındıqdan sonra təsdiqlənmiş sayılır.**

## 4. Brute-force sualına cavab

Hücumçu dəqiqədə 1000 şifrə yoxlayırsa, yalnız hesabı daimi bloklamaq düzgün yanaşma deyil: hücumçu qəsdən çoxlu səhv cəhd göndərərək real istifadəçinin hesabını əlçatmaz edə bilər.

Təklif etdiyim müdafiə qatları:

1. Real istifadəçinin 2–3 səhv cəhdini dərhal bloklamamaq.
2. IP + hesab kombinasiyası üzrə və IP üzrə ümumi rate limit tətbiq etmək.
3. Uğursuz cəhdlər artdıqca progressive delay tətbiq etmək.
4. Şübhəli davranışda CAPTCHA və ya əlavə təsdiq istəmək.
5. Daimi bloklama əvəzinə qısa müddətli gecikmə və risk əsaslı yoxlama seçmək.
6. Şifrə düzgün olsa belə, hesabı qorumaq üçün 2FA/MFA təklif etmək.
7. Paylanmış hücumlarda təkcə IP-yə güvənməmək; hesab, cihaz və davranış siqnallarını birlikdə qiymətləndirmək.

Mənim üçün ən praktik yanaşma rate limiting, progressive delay və risk əsaslı əlavə təsdiqin birlikdə istifadəsidir.

## 5. Məhdudiyyətlər

- Rate-limit sayğacları demo üçün proses yaddaşında saxlanılır; server yenidən başladıqda sıfırlanır. Çoxprosesli/real sistemdə Redis və ya oxşar mərkəzləşdirilmiş saxlama istifadə edilməlidir.
- Lokal HTTP testində `Secure` cookie atributu standart olaraq söndürülür. HTTPS mühitində `COOKIE_SECURE=1` təyin edilməlidir.
- Bu demo tam production autentifikasiya sistemi deyil. CSRF qoruması, MFA, təhlükəsiz parol bərpası, audit siyasəti və mərkəzləşdirilmiş rate limiting əlavə edilməlidir.
- Testlər Burp Suite/ZAP ilə deyil, lokal Flask test client, brauzer DevTools və Python skriptləri ilə aparılıb.

## 6. Nəticə və AI istifadəsi

Tapşırıqda tələb olunan minimum üç zəiflik əvəzinə altı zəiflik araşdırılıb. Hər biri üçün izah, risk, OWASP kateqoriyası, sübut və düzəliş təqdim olunub. Zəif və düzəldilmiş versiyalar ayrıca saxlanılıb.

Hesabatı yazarkən AI alətlərindən də kömək almışam, amma bütün kodları və test nəticələrini özüm lokal mühitdə yoxlayıb təsdiqləmişəm.
