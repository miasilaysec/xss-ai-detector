from fastapi import FastAPI, Request, Form, HTTPException, BackgroundTasks, Depends
import traceback
import sys
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, RedirectResponse
import json
import os
import re
import time
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
import subprocess
import tempfile
import threading
import shutil
from pydantic import BaseModel
import secrets
import hashlib
import smtplib
from email.message import EmailMessage

from .scanner import scan_url, scan_url_sqli
from .sqli_active_check import analyze_sqli_payload
from .xss_active_check import analyze_xss_payload
from .passive_scanner import crawl_and_scan, render_dashboard_html
from .auth import admin_required
from .init_db import init_db as init_app_db

app = FastAPI(title="AI XSS Detector")

# Cookie tabanlı çok kullanıcılı oturum
SESSION_COOKIE_NAME = "xss_panel_session"
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@example.com")
# Varsayılan parola yoktur: PANEL_PASSWORD tanımlı değilse ilk admin hesabı oluşturulmaz.
ADMIN_PASSWORD = os.getenv("PANEL_PASSWORD")


def send_email(to_email: str, subject: str, body: str) -> None:
    """
    Basit SMTP e-posta gönderimi.
    Ortam değişkenleri ayarlı değilse, içeriği sadece konsola yazar.
    """
    host = os.getenv("SMTP_HOST")
    port = int(os.getenv("SMTP_PORT", "587"))
    user = os.getenv("SMTP_USER")
    pwd = os.getenv("SMTP_PASSWORD")
    sender = os.getenv("SMTP_FROM", user or "no-reply@example.com")

    if not host or not user or not pwd:
        print(f"[EMAIL-DEV] To: {to_email} | Subject: {subject}\n{body}\n")
        return

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        with smtplib.SMTP(host, port) as s:
            s.starttls()
            s.login(user, pwd)
            s.send_message(msg)
    except Exception as e:
        print(f"[EMAIL-ERROR] {e}")


def _hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    pwd_bytes = password.encode("utf-8")
    salt_bytes = salt.encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt_bytes, 100_000)
    return f"{salt}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt, _hash = stored.split("$", 1)
    except ValueError:
        return False
    calc = _hash_password(password, salt)
    return secrets.compare_digest(calc, stored)


def _validate_email_address(raw: str) -> tuple[str | None, str | None]:
    """
    E-posta: kullanici@alan.ad şeklinde olmalı (@ sonrası en az bir nokta ve geçerli uzantı, ör. gmail.com, icloud.com).
    Dönüş: (normalize_edilmiş_email, hata_metni). Geçerliyse hata_metni None.
    """
    if not raw or not isinstance(raw, str):
        return None, "Geçerli bir e-posta adresi girin."
    email = raw.strip().lower()
    if len(email) > 254:
        return None, "E-posta adresi çok uzun."
    if email.count("@") != 1:
        return None, "E-posta tek bir @ içermeli ve alan adı şu biçimde olmalıdır: kullanici@gmail.com"
    local, domain = email.split("@", 1)
    if not local or len(local) > 64:
        return None, "E-posta adresinin @ öncesi kısmı geçersiz."
    if ".." in local or local.startswith(".") or local.endswith("."):
        return None, "E-posta adresinin @ öncesi kısmı geçersiz."
    if not re.match(r"^[a-z0-9]([a-z0-9._%+\-]{0,62}[a-z0-9])?$", local):
        return None, "E-posta adresinin @ öncesi kısmı geçersiz karakterler içeriyor."
    if not domain or ".." in domain:
        return None, "Alan adı geçersiz."
    if "." not in domain:
        return None, "@ sonrası mutlaka bir alan adı olmalıdır (örnek: kullanici@gmail.com veya kullanici@icloud.com)."
    labels = domain.split(".")
    if len(labels) < 2:
        return None, "Alan adı geçersiz."
    tld = labels[-1]
    if len(tld) < 2 or not tld.isalpha():
        return None, "Alan adı uzantısı (ör. .com, .net, .tr) en az 2 harf olmalıdır."
    for lab in labels:
        if not lab or len(lab) > 63:
            return None, "Alan adı geçersiz."
        if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", lab):
            return None, "Alan adı geçersiz."
    return email, None


def _create_session(user_id: int) -> str:
    token = secrets.token_hex(32)
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO sessions (user_id, token, created_at, last_seen) VALUES (?, ?, ?, ?)",
            (user_id, token, datetime.utcnow().isoformat(), datetime.utcnow().isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def _get_user_by_session(token: str) -> dict | None:
    if not token:
        return None
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT u.id, u.username, u.email, u.role FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ?",
            (token,),
        )
        row = cur.fetchone()
        if not row:
            return None
        # last_seen güncelle
        cur.execute(
            "UPDATE sessions SET last_seen = ? WHERE token = ?",
            (datetime.utcnow().isoformat(), token),
        )
        conn.commit()
        return {"id": row["id"], "username": row["username"], "email": row["email"], "role": row["role"]}
    finally:
        conn.close()


def require_user(request: Request) -> dict:
    """
    Panel erişimi için oturum kontrolü.
    Giriş yapmamış kullanıcıyı /login sayfasına yönlendirir.
    """
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = _get_user_by_session(token) if token else None
    if not user:
        raise HTTPException(
            status_code=302,
            detail="Redirect to login",
            headers={"Location": "/login"},
        )
    return user


def require_admin(request: Request) -> dict:
    """
    Sadece admin rolüne sahip kullanıcılar için erişim.
    """
    user = require_user(request)
    if (user.get("role") or "user") != "admin":
        raise HTTPException(status_code=403, detail="Yetkisiz (sadece admin).")
    return user


def page_ctx(request: Request, **kwargs) -> dict:
    """Şablonlara request + oturumdaki kullanıcıyı (varsa) geçirir."""
    user = kwargs.pop("user", None)
    if user is None:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        user = _get_user_by_session(token) if token else None
    return {"request": request, "user": user, **kwargs}


def _sanitize_cli_arg(s: str | None, max_len: int = 8192) -> str | None:
    """
    subprocess argv için ek doğrulama (shell kullanılmıyor; liste ile çağrı güvenli, bu savunma derinliği sağlar).
    """
    if s is None:
        return None
    if len(s) > max_len:
        raise ValueError("Parametre çok uzun.")
    if "\x00" in s or "\n" in s or "\r" in s:
        raise ValueError("Parametre geçersiz karakter içeriyor (satır sonu veya null).")
    return s


def _as_form_bool(value: str | bool | None) -> bool:
    """HTML form alanlarından gelen true/false değerlerini güvenli şekilde normalize eder."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "on", "yes", "y"}


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request}
    )

@app.get("/home")
def homepage(request: Request):
    return templates.TemplateResponse(
        "home.html",
        page_ctx(request),
    )

# ======================
# TEMPLATE & STATIC
# ======================
templates = Jinja2Templates(directory="backend/templates")
app.mount("/static", StaticFiles(directory="backend/static"), name="static")


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str | None = None, info: str | None = None):
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": error,
            "info": info,
        },
    )


@app.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    email_norm, email_err = _validate_email_address(email)
    if email_err:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": email_err},
            status_code=200,
        )

    conn = get_db_conn()
    user_row = None
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, email, username, password_hash, temp_password_hash, role, email_verified FROM users WHERE email = ?",
            (email_norm,),
        )
        user_row = cur.fetchone()

        # Hiç kullanıcı yoksa ve PANEL_PASSWORD tanımlıysa, ilk girişte admin hesabını oluştur
        if not user_row:
            cur.execute("SELECT COUNT(*) as c FROM users")
            count = cur.fetchone()["c"]
            if (
                ADMIN_PASSWORD
                and count == 0
                and email_norm == ADMIN_EMAIL.strip().lower()
                and secrets.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8"))
            ):
                pwd_hash = _hash_password(password)
                cur.execute(
                    "INSERT INTO users (email, username, password_hash, role, email_verified, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (email_norm, "admin", pwd_hash, "admin", 1, datetime.utcnow().isoformat()),
                )
                conn.commit()
                cur.execute(
                    "SELECT id, email, username, password_hash, temp_password_hash, role, email_verified FROM users WHERE email = ?",
                    (email_norm,),
                )
                user_row = cur.fetchone()

        if user_row:
            stored_pwd = user_row["password_hash"]
            # Sadece kalıcı şifre ile girişe izin ver
            if stored_pwd and _verify_password(password, stored_pwd):
                token = _create_session(user_row["id"])
                response = RedirectResponse(url="/home", status_code=303)
                response.set_cookie(
                    SESSION_COOKIE_NAME,
                    token,
                    httponly=True,
                    samesite="lax",
                )
                return response
    finally:
        conn.close()

    # Hatalı girişte aynı sayfayı hata mesajı ile göster (200 döndür ki tarayıcı "invalid response" göstermesin)
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": "Kullanıcı adı veya parola hatalı.",
        },
        status_code=200,
    )


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, error: str | None = None, info: str | None = None):
    return templates.TemplateResponse(
        "register.html",
        {
            "request": request,
            "error": error,
            "info": info,
        },
    )


@app.post("/register")
def register_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
):
    email, email_err = _validate_email_address(email)
    if email_err:
        return templates.TemplateResponse(
            "register.html",
            {
                "request": request,
                "error": email_err,
                "info": None,
            },
            status_code=400,
        )
    if password != password2:
        return templates.TemplateResponse(
            "register.html",
            {
                "request": request,
                "error": "Parolalar uyuşmuyor.",
                "info": None,
            },
            status_code=400,
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            "register.html",
            {
                "request": request,
                "error": "Parola en az 6 karakter olmalıdır.",
                "info": None,
            },
            status_code=400,
        )
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email = ?", (email,))
        if cur.fetchone():
            return templates.TemplateResponse(
                "register.html",
                {
                    "request": request,
                    "error": "Bu e-posta ile zaten bir hesap var.",
                    "info": None,
                },
                status_code=400,
            )
        # Kalıcı şifre oluştur
        pwd_hash = _hash_password(password)
        cur.execute(
            "INSERT INTO users (email, password_hash, role, email_verified, created_at) VALUES (?, ?, ?, ?, ?)",
            (email, pwd_hash, "user", 1, datetime.utcnow().isoformat()),
        )
        conn.commit()
        user_id = cur.lastrowid
    finally:
        conn.close()

    # İsteğe bağlı: otomatik giriş
    token = _create_session(user_id)
    response = RedirectResponse(url="/home", status_code=303)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/logout")
def logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        conn = get_db_conn()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
        finally:
            conn.close()
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


@app.get("/bilgilerim", response_class=HTMLResponse)
def account_info(request: Request, user: dict = Depends(require_user)):
    return templates.TemplateResponse("account_info.html", page_ctx(request, user=user))


@app.get("/setup-account", response_class=HTMLResponse)
def setup_account_page(request: Request, user: dict = Depends(require_user), error: str | None = None):
    # Eğer kullanıcı zaten kalıcı şifreye sahipse, ana sayfaya at
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],))
        row = cur.fetchone()
        if row and row["password_hash"]:
            return RedirectResponse(url="/home", status_code=303)
    finally:
        conn.close()

    return templates.TemplateResponse(
        "setup_account.html",
        {
            "request": request,
            "error": error,
        },
    )


@app.post("/setup-account")
def setup_account_submit(
    request: Request,
    user: dict = Depends(require_user),
    username: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
):
    if password != password2:
        return setup_account_page(request, user=user, error="Parolalar uyuşmuyor.")
    if len(password) < 6:
        return setup_account_page(request, user=user, error="Parola en az 6 karakter olmalıdır.")

    conn = get_db_conn()
    try:
        cur = conn.cursor()
        # Kullanıcı adı benzersiz olsun
        cur.execute("SELECT id FROM users WHERE username = ? AND id != ?", (username, user["id"]))
        if cur.fetchone():
            return setup_account_page(request, user=user, error="Bu kullanıcı adı zaten kullanılıyor.")

        pwd_hash = _hash_password(password)
        cur.execute(
            "UPDATE users SET username = ?, password_hash = ?, temp_password_hash = NULL, email_verified = 1 WHERE id = ?",
            (username, pwd_hash, user["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    return RedirectResponse(url="/home", status_code=303)


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, admin: dict = Depends(require_admin)):
    conn = get_db_conn()
    users: list[dict] = []
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, email, username, role, email_verified, created_at FROM users ORDER BY created_at DESC"
        )
        rows = cur.fetchall()
        for r in rows:
            users.append(
                {
                    "id": r["id"],
                    "email": r["email"],
                    "username": r["username"],
                    "role": r["role"],
                    "email_verified": bool(r["email_verified"]),
                    "created_at": r["created_at"],
                }
            )
    finally:
        conn.close()

    return templates.TemplateResponse(
        "admin_users.html",
        page_ctx(request, user=admin, users=users),
    )


@app.get("/setup-account", response_class=HTMLResponse)
def setup_account_page(request: Request, user: dict = Depends(require_user), error: str | None = None):
    # Eğer kullanıcı zaten kalıcı şifreye sahipse, ana sayfaya at
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],))
        row = cur.fetchone()
        if row and row["password_hash"]:
            return RedirectResponse(url="/home", status_code=303)
    finally:
        conn.close()

    return templates.TemplateResponse(
        "setup_account.html",
        {
            "request": request,
            "error": error,
        },
    )


@app.post("/setup-account")
def setup_account_submit(
    request: Request,
    user: dict = Depends(require_user),
    username: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
):
    if password != password2:
        return setup_account_page(request, user=user, error="Parolalar uyuşmuyor.")
    if len(password) < 6:
        return setup_account_page(request, user=user, error="Parola en az 6 karakter olmalıdır.")

    conn = get_db_conn()
    try:
        cur = conn.cursor()
        # Kullanıcı adı benzersiz olsun
        cur.execute("SELECT id FROM users WHERE username = ? AND id != ?", (username, user["id"]))
        if cur.fetchone():
            return setup_account_page(request, user=user, error="Bu kullanıcı adı zaten kullanılıyor.")

        pwd_hash = _hash_password(password)
        cur.execute(
            "UPDATE users SET username = ?, password_hash = ?, temp_password_hash = NULL, email_verified = 1 WHERE id = ?",
            (username, pwd_hash, user["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    return RedirectResponse(url="/home", status_code=303)

# --- Database helper (SQLite) ---
DB_PATH = Path(__file__).parent / "data" / "app.db"

# Tablolar yoksa açılışta oluştur (mevcut veriye dokunmaz)
init_app_db()

def get_db_conn():
    # Ensure DB exists and tables created
    try:
        # Increase timeout to reduce "database is locked" during concurrent reads/writes
        conn = sqlite3.connect(DB_PATH, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception:
        # Try to initialize DB if missing
        try:
            from . import init_db as _init
            _init.init_db()
            conn = sqlite3.connect(DB_PATH, timeout=30)
            conn.row_factory = sqlite3.Row
            return conn
        except Exception:
            raise

def record_scan(url: str, scan_type: str, risk_score: float | None, detected: dict | None):
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scans (url, scan_type, risk_score, detected, timestamp) VALUES (?, ?, ?, ?, ?)",
            (url, scan_type, risk_score if risk_score is not None else 0.0, json.dumps(detected or {}), datetime.utcnow().isoformat())
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_scan(scan_id: int, detected: dict, risk_score: float | None = None):
    """Mevcut tarama kaydının detected (ve isteğe bağlı risk_score) alanını günceller."""
    payload = json.dumps(detected)
    last_err: Exception | None = None
    # Retry on SQLITE_BUSY / "database is locked"
    for attempt in range(6):
        conn = get_db_conn()
        try:
            cur = conn.cursor()
            if risk_score is not None:
                cur.execute(
                    "UPDATE scans SET detected = ?, risk_score = ? WHERE id = ?",
                    (payload, risk_score, scan_id),
                )
            else:
                cur.execute("UPDATE scans SET detected = ? WHERE id = ?", (payload, scan_id))
            conn.commit()
            return
        except sqlite3.OperationalError as e:
            last_err = e
            msg = str(e).lower()
            if "locked" in msg or "busy" in msg:
                try:
                    time.sleep(0.15 * (attempt + 1))
                except Exception:
                    pass
                continue
            raise
        finally:
            try:
                conn.close()
            except Exception:
                pass
    if last_err:
        raise last_err

def get_stats():
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) as total FROM scans")
        total = cur.fetchone()["total"]
        cur.execute("SELECT COUNT(*) as xss_total FROM scans WHERE lower(scan_type) = 'xss'")
        xss_total = cur.fetchone()["xss_total"]
        cur.execute("SELECT COUNT(*) as sqli_total FROM scans WHERE lower(scan_type) = 'sqli'")
        sqli_total = cur.fetchone()["sqli_total"]
        # last 7 days
        seven_days_ago = (datetime.utcnow() - timedelta(days=7)).isoformat()
        cur.execute("SELECT COUNT(*) as last7 FROM scans WHERE timestamp >= ?", (seven_days_ago,))
        last7 = cur.fetchone()["last7"]
        return {
            "total": total or 0,
            "xss": xss_total or 0,
            "sqli": sqli_total or 0,
            "last7": last7 or 0
        }
    finally:
        conn.close()


def enrich_findings_in_detected(detected: dict, seed_url: str | None = None) -> dict:
    """
    Ensure detected dict has 'findings' list with friendly_summary, friendly_action and display_url fields.
    Modifies in place and returns detected.
    """
    if not isinstance(detected, dict):
        return detected

    findings = detected.get("findings") or []
    enriched = []
    for fx in findings:
        if not isinstance(fx, dict):
            enriched.append(fx)
            continue
        # ensure display_url
        fx["display_url"] = fx.get("url") or seed_url or detected.get("seed_url") or ""

        # friendly summary/action if missing
        if not fx.get("friendly_summary") or not fx.get("friendly_action"):
            # basic mapping
            cid = (fx.get("id") or "").upper()
            title = fx.get("title", "")
            detail = ""
            if isinstance(fx.get("evidence"), dict):
                detail = (fx.get("evidence") or {}).get("detail", "") or ""
            summary = "Bu bulgu daha fazla inceleme gerektirir."
            action = (
                "1) Hatanın kaynağını yeniden üretin: ilgili URL'yi ve parametreleri not edin.\n"
                "2) Response body ve header'ları kaydedin (ör. curl -i).\n"
                "3) İlgili sunucu kodunu (controller, template, middleware) bulun; kullanıcı girdisinin nerede işlendiğini inceleyin.\n"
                "4) Girdinin doğrulanıp doğrulanmadığını ve çıktı sırasında uygun encoding uygulandığını kontrol edin.\n"
                "5) Düzeltme uyguladıktan sonra aynı testleri tekrarlayın ve sonucu kaydedin."
            )
            if "NO-HTTPS" in cid or "HTTPS" in title.upper():
                summary = (
                    "Site şu an HTTPS (şifreli bağlantı) kullanmıyor veya HTTP istekleri HTTPS'e yönlendirilmiyor. "
                    "Kaynak: Sunucunun 80 portundaki yanıtı ve yönlendirme ayarları. "
                    "Risk: Kullanıcı ile sunucu arasındaki trafik dinlenebilir; oturum çerezleri ve şifreler açık gidebilir."
                )
                action = (
                    "1) Hemen geçerli bir TLS sertifikası edinin (Let's Encrypt önerilir).\n"
                    "2) Tüm HTTP trafiğini 301 ile HTTPS'e yönlendirin.\n"
                    "3) HSTS başlığı ekleyin: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
                )
            elif "ENV" in cid or "ENV" in title.upper():
                summary = (
                    ".env veya benzeri yapılandırma dosyası web üzerinden doğrudan erişilebilir. "
                    "Kaynak: Web sunucusunun kök dizininde veya alt dizinde bulunan .env dosyası; sunucu bu dosyayı metin olarak sunuyor. "
                    "Risk: Veritabanı şifreleri, API anahtarları gibi hassas bilgiler saldırganlar tarafından okunabilir."
                )
                action = (
                    "1) .env dosyasını web root'tan kaldırın ve dosya sisteminde güvenli bir yere taşıyın.\n"
                    r"2) Nginx için örnek: location ~ /\.env { deny all; }" + "\n"
                    "3) Eğer anahtarlar sızdıysa, ilgili API/secret anahtarlarını iptal edip yenileyin."
                )
            elif "MIXED" in cid or "MIXED" in title.upper():
                summary = (
                    "HTTPS ile sunulan sayfada script, resim veya stil gibi kaynaklar HTTP (şifresiz) adreslerden yükleniyor. "
                    "Kaynak: Sayfa HTML'indeki script/img/link etiketlerinde http:// ile verilen URL'ler. "
                    "Risk: Tarayıcılar mixed content'i engelleyebilir veya kullanıcı uyarısı verir; şifresiz kaynaklar değiştirilerek saldırı yapılabilir."
                )
                action = (
                    "1) Tüm statik ve üçüncü taraf kaynakları HTTPS üzerinden sunun.\n"
                    "2) Kodda protocol-relative (//example.com/...) veya https:// kullanın.\n"
                    "3) CDN/harici servislerin HTTPS desteklediğinden emin olun."
                )
            elif "COOKIE" in cid:
                summary = (
                    "Sunucunun gönderdiği çerezlerde Secure, HttpOnly veya SameSite güvenlik bayrakları eksik. "
                    "Kaynak: HTTP yanıtındaki Set-Cookie başlıkları (sunucu tarafı uygulama veya framework ayarları). "
                    "Risk: Çerezler şifresiz bağlantıda sızabilir (Secure yoksa), JavaScript ile okunabilir (HttpOnly yoksa) veya siteler arası isteklerde gönderilir (SameSite yoksa)."
                )
                action = (
                    "1) Oturum çerezlerine Secure, HttpOnly ve SameSite=Lax/Strict ekleyin.\n"
                    "2) Örnek: Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax\n"
                    "3) İstemci tarafı erişim gerekmiyorsa HttpOnly kullanarak JS erişimini engelleyin."
                )
            elif "SQLI" in cid:
                summary = (
                    "Uygulama, kullanıcı girdisini SQL sorgusuna güvenli şekilde bağlamadan kullanıyor; parametrelerde SQL enjeksiyonu izi görüldü. "
                    "Kaynak: İlgili URL'deki parametreler (GET/POST) ve sunucu tarafında bu parametrelerle çalışan veritabanı sorguları. "
                    "Risk: Saldırgan sorguyu değiştirerek veritabanından veri okuyabilir, silebilir veya yetkisiz işlem yapabilir."
                )
                action = (
                    "1) Tüm DB sorgularında parametrized queries / prepared statements kullanın (ör. PDO, parametrized API).\n"
                    "2) Girdi doğrulama: beklenen tip ve uzunluk kontrolü, whitelist kullanın.\n"
                    "3) DB kullanıcı izinlerini kısıtlayın (least privilege)."
                )
            elif "XSS" in cid:
                summary = (
                    "Kullanıcıdan alınan veri sayfaya yansıtılırken HTML/script olarak yorumlanabiliyor veya zararlı script çalışabiliyor. "
                    "Kaynak: Form alanları, URL parametreleri veya depolanan içerik; sunucu veya istemci tarafında bu verinin escape edilmeden HTML'e yazılması. "
                    "Risk: Saldırgan kullanıcı oturumunu çalabilir, sayfa içeriğini değiştirebilir veya kullanıcı adına işlem yaptırabilir."
                )
                action = (
                    "1) Kullanıcı girdilerini output tarafında HTML-escape edin (PHP: htmlspecialchars($s, ENT_QUOTES, 'UTF-8')).\n"
                    "2) CSP ekleyin (ör: Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-...').\n"
                    "3) Inline script ve untrusted HTML kullanımından kaçının; gerekiyorsa DOMPurify gibi sanitizer kullanın."
                )
            elif "PATH-SCAN" in cid or "PATH" in title.upper():
                summary = (
                    "Yaygın yönetim veya sistem dizinleri (örn. /admin, /phpmyadmin) veya hassas dosya yolları web üzerinden erişilebilir. "
                    "Kaynak: Sunucudaki bu dizinlerin web root altında olması ve erişimin kısıtlanmaması. "
                    "Risk: Saldırgan zayıf şifre veya açık panel bulup sisteme girebilir; bilgi sızıntısı artar."
                )
                action = (
                    "1) Gereksiz endpoint'leri production ortamında devre dışı bırakın.\n"
                    "2) Yönetim panellerini IP beyaz liste veya authentication arkasına alın.\n"
                    "3) 403/404 yerine bilgi sızdırmayan minimal yanıt verin."
                )
            elif "CSP" in cid or "CONTENT-SECURITY-POLICY" in title.upper():
                summary = (
                    "Content-Security-Policy (CSP) HTTP başlığı eksik veya yeterince kısıtlayıcı değil. "
                    "Kaynak: Sunucu yanıtında CSP başlığının hiç gönderilmemesi veya çok gevşek (örn. default-src *) tanımlanması. "
                    "Risk: XSS ve data injection saldırıları daha kolay başarılı olur; tarayıcı hangi kaynaklara izin verileceğini bilemez."
                )
                action = (
                    "1) Başlangıç için katı bir CSP uygulayın: Content-Security-Policy: default-src 'self';\n"
                    "2) Dinamik script gerekiyorsa nonce/tabanlı yaklaşım kullanın.\n"
                    "3) CSP raporlama ile (report-uri/report-to) olası ihlalleri gözlemleyin."
                )
            elif "TLS" in cid or "TLS" in title.upper():
                summary = (
                    "TLS/SSL sertifikası veya sunucu şifreleme ayarlarında zayıflık var (eski protokol, zayıf cipher veya hatalı sertifika). "
                    "Kaynak: Web sunucusunun (Apache/Nginx vb.) TLS yapılandırması ve kullanılan sertifika. "
                    "Risk: Bağlantı dinlenebilir veya ortadaki adam (MITM) saldırısına açık olabilir."
                )
                action = (
                    "1) TLS 1.2 ve TLS 1.3'ü destekleyin ve eski protokolleri (TLS1.0/1.1/SSL) devre dışı bırakın.\n"
                    "2) Güçlü cipher suite'leri tercih edin (AES-GCM, ChaCha20) ve RC4/MD5 gibi zayıfları kapatın.\n"
                    "3) Sertifika zincirini, süresini ve CN/SAN ayarlarını doğrulayın (SSL Labs testi yapın)."
                )
            elif "CORS" in cid or "API" in title.upper():
                summary = (
                    "API veya CORS ayarlarında risk var; örneğin tüm origin'lere izin (Access-Control-Allow-Origin: *) veya rate limit yok. "
                    "Kaynak: Sunucunun API yanıtlarında gönderdiği CORS başlıkları ve endpoint'lerin kimlik doğrulama/limit mantığı. "
                    "Risk: Başka siteler sizin API'nizi kullanıcı adına çağırabilir; hassas veri sızabilir veya kötüye kullanım artar."
                )
                action = (
                    "1) Access-Control-Allow-Origin: * kullanmayın; sadece güvenli origin'leri listeleyin.\n"
                    "2) Rate limiting uygulayın (ör: 100 req/min) ve authentication/authorization doğrulayın.\n"
                    "3) Hassas API'lerde CORS sınırlarını ve CSRF korumasını değerlendirin."
                )
            elif "CSRF" in cid or "CSRF" in title.upper() or "token" in title.lower():
                summary = (
                    "Form, state değiştiren bir işlem (kayıt, silme vb.) yapıyor ama CSRF token veya benzeri doğrulama yok. "
                    "Kaynak: İlgili sayfadaki POST formu (iletişim, fiyat teklifi vb.); sunucu tarafında formu işleyen kod token kontrolü yapmıyor. "
                    "Risk: Saldırgan kullanıcıyı kandırarak kendi sitesinden bu formu gönderebilir; kullanıcı bilmeden işlem yaptırılır."
                )
                action = (
                    "1) Her formda benzersiz, oturuma bağlı bir CSRF token üretin ve doğrulayın.\n"
                    "2) SameSite cookie kullanın; kritik işlemlerde ek doğrulama (re-authentication) isteyin.\n"
                    "3) Referer/Origin başlığını kontrol edin (ek önlem olarak)."
                )
            elif "POWERED" in cid or "X-POWERED" in title.upper() or "POWERED-BY" in title.upper():
                summary = (
                    "Sunucu, X-Powered-By veya benzeri HTTP başlığı ile kullandığınız yazılımı (PHP, ASP.NET vb.) ve sürümü dışarıya bildiriyor. "
                    "Kaynak: Web sunucusu veya uygulama framework'ünün yanıta eklediği başlık (örn. X-Powered-By: PHP/5.3.29). "
                    "Risk: Saldırgan hangi teknoloji ve sürüm kullanıldığını bilerek bilinen açıkları hedefler; gereksiz bilgi sızıntısı oluşur."
                )
                action = (
                    "1) Sunucu veya framework ayarlarından X-Powered-By başlığını kapatın (örn. PHP: expose_php=Off).\n"
                    "2) Nginx/Apache ile başlığı gizleyin veya boş değer gönderin.\n"
                    "3) Sürüm bilgisi veren diğer başlıkları da gözden geçirin."
                )
            elif "ROBOTS" in cid or "SITEMAP" in cid or "YOL" in title.upper() or "KEŞFEDİLEN" in title.upper() or "PATH" in cid or "Dizin" in title or "Dosya" in title:
                summary = (
                    "Bu URL'deki dizin veya dosya (örn. robots.txt, sitemap.xml) web üzerinden doğrudan erişilebilir ve HTTP 200 dönüyor. "
                    "Kaynak: Sunucunun bu yolu dosya olarak sunması veya uygulamanın bu path'i işleyip içerik döndürmesi. "
                    "Risk: Saldırgan site yapısını ve hassas yolları keşfedebilir; robots.txt/sitemap bazen gizlenmesi gereken path'leri ifşa eder."
                )
                action = (
                    "1) Hassas veya gereksiz path'leri web root dışına taşıyın veya erişimi kısıtlayın.\n"
                    "2) robots.txt/sitemap'te yalnızca gerçekten açık olması gereken URL'leri listeliyin.\n"
                    "3) Gerekirse bu path'lerde 403/404 dönün veya kimlik doğrulama isteyin."
                )
            else:
                if detail or title:
                    summary = (
                        "Bu bulgu, tespit edilen durumu daha detaylı incelemenizi gerektirir. "
                        "Kaynak: Yukarıdaki etkilenen URL ve ilgili sayfa veya parametreler; teknik detaylar karttaki listede yer alıyor. "
                        "Öneri: Detay (detail) alanındaki açıklamayı okuyup sunucu tarafı kodu ve yapılandırmayı buna göre gözden geçirin."
                    )
            # normalize action:
            try:
                import re as _re
                # collapse multiple blank lines
                action = _re.sub(r'\n\s*\n+', '\n', action)
                # trim lines and remove leading/trailing spaces
                lines = [ln.strip() for ln in action.splitlines() if ln.strip()]
                action = "\n".join(lines)
            except Exception:
                pass
            fx["friendly_summary"] = summary
            fx["friendly_action"] = action
            # single-line collapsed version for UI
            try:
                fx["friendly_action_single"] = re.sub(r'\s+', ' ', action).strip()
            except Exception:
                fx["friendly_action_single"] = action.replace('\n', ' ')
        # build friendly_steps from friendly_action (split and clean numeric prefixes)
        try:
            import re as _re
            steps = []
            raw = fx.get("friendly_action") or ""
            for line in raw.splitlines():
                s = line.strip()
                if not s:
                    continue
                # remove leading numbering like "1) ", "1. ", "1 "
                s = _re.sub(r'^\s*\d+\s*[\.\)]\s*', '', s)
                steps.append(s)
            if steps:
                fx["friendly_steps"] = steps
        except Exception:
            fx["friendly_steps"] = None
        enriched.append(fx)
    detected["findings"] = enriched
    return detected


# ======================
# API ENDPOINT
# ======================
@app.get("/scan")
def scan(target_url: str):
    return scan_url(target_url)

# ======================
# EĞİTİCİ SAYFALAR
# ======================
@app.get("/xss-nedir")
def xss_nedir(request: Request):
    return templates.TemplateResponse("xss_nedir.html", page_ctx(request))

@app.get("/xss-nasil-calisir")
def xss_nasil_calisir(request: Request):
    return templates.TemplateResponse("xss_nasil_calisir.html", page_ctx(request))

@app.get("/xss-nasil-anlasilir")
def xss_nasil_anlasilir(request: Request):
    return templates.TemplateResponse("xss_nasil_anlasilir.html", page_ctx(request))

@app.get("/xss-korunma")
def xss_korunma(request: Request):
    return templates.TemplateResponse("xss_korunma.html", page_ctx(request))

# ======================
# SQLi EĞİTİCİ SAYFALAR
# ======================
@app.get("/sqli-nedir")
def sqli_nedir(request: Request):
    return templates.TemplateResponse("sqli_nedir.html", page_ctx(request))

@app.get("/sqli-nasil-calisir")
def sqli_nasil_calisir(request: Request):
    return templates.TemplateResponse("sqli_nasil_calisir.html", page_ctx(request))

@app.get("/sqli-nasil-anlasilir")
def sqli_nasil_anlasilir(request: Request):
    return templates.TemplateResponse("sqli_nasil_anlasilir.html", page_ctx(request))

@app.get("/sqli-korunma")
def sqli_korunma(request: Request):
    return templates.TemplateResponse("sqli_korunma.html", page_ctx(request))

# ======================
# AI İLE XSS TESPİTİ (RISK BAR)
# ======================
@app.get("/ai-xss-tespiti")
def ai_web_security(request: Request):
    return templates.TemplateResponse(
        "ai_xss_tespiti.html",
        page_ctx(request),
    )

@app.get("/ai-xss-scan")
def ai_xss_scan(request: Request, target_url: str | None = None):
    result = None
    if target_url:
        result = scan_url(target_url)

    return templates.TemplateResponse(
        "ai_xss_scan.html",
        page_ctx(
            request,
            result=result,
            text_result=None,
            error=(result.get("error") if isinstance(result, dict) and "error" in result else None),
        ),
    )


@app.post("/ai-xss-text")
def ai_xss_text(request: Request, payload: str = Form(...)):
    text_result = analyze_xss_payload(payload)
    return templates.TemplateResponse(
        "ai_xss_scan.html",
        page_ctx(request, result=None, text_result=text_result),
    )

@app.get("/ai-sqli-scan")
def ai_sqli_scan(request: Request, target_url: str | None = None):
    result = None
    if target_url:
        result = scan_url_sqli(target_url)

    return templates.TemplateResponse(
        "ai_sqli_scan.html",
        page_ctx(request, result=result, text_result=None),
    )


@app.post("/ai-sqli-text")
def ai_sqli_text(request: Request, payload: str = Form(...)):
    text_result = analyze_sqli_payload(payload)
    return templates.TemplateResponse(
        "ai_sqli_scan.html",
        page_ctx(request, result=None, text_result=text_result),
    )

@app.get("/ai-idor-scan")
def ai_idor_scan(request: Request):
    return templates.TemplateResponse(
        "ai_idor_scan.html",
        page_ctx(request),
    )


# ── Pasif Tarayıcı ──────────────────────────────────────────────────────────

@app.get("/passive-scan")
def passive_scan_page(user: dict = Depends(require_user)):
    return RedirectResponse(url="/bulgular", status_code=302)


@app.post("/passive-scan", response_class=HTMLResponse)
def passive_scan_submit(
    request: Request,
    user: dict = Depends(require_user),
    url: str = Form(...),
    max_pages: int = Form(15),
    delay: float = Form(0.2),
    timeout: float = Form(10.0),
):
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        report = crawl_and_scan(url, max_pages=max_pages, delay=delay, timeout=timeout)
    except Exception as e:
        return templates.TemplateResponse(
            "passive_scan.html",
            page_ctx(
                request,
                user=user,
                url=url,
                max_pages=max_pages,
                delay=delay,
                timeout=timeout,
                error=str(e),
            ),
        )

    risk_score = float((report.get("risk") or {}).get("risk_percent", 0.0))
    raw_findings = report.get("findings") or []

    # Convert to standard findings format for DB
    std_findings = []
    for i, f in enumerate(raw_findings, start=1):
        sev = str(f.get("severity") or "INFO").upper()
        std_findings.append({
            "id": f.get("id") or f"PASSIVE-{i}",
            "severity": sev,
            "category": "Pasif Tarama",
            "title": f.get("title") or "Bulgu",
            "url": f.get("url") or url,
            "evidence": f.get("evidence") or {},
            "recommendation": f.get("recommendation") or "",
            "display_url": f.get("url") or url,
        })

    detected = {
        "seed_url": url,
        "findings": std_findings,
        "passive_report": {
            "scanned_at": report.get("scanned_at"),
            "pages_scanned": report.get("pages_scanned"),
            "unique_urls_seen": report.get("unique_urls_seen"),
            "risk": report.get("risk"),
        },
    }

    scan_id = None
    try:
        scan_id = record_scan(url, "passive", risk_score, detected)
    except Exception:
        pass

    dashboard_html = render_dashboard_html(report)

    return templates.TemplateResponse(
        "passive_scan.html",
        page_ctx(
            request,
            user=user,
            url=url,
            max_pages=max_pages,
            delay=delay,
            timeout=timeout,
            dashboard_html=dashboard_html,
            scan_id=scan_id,
            pages_scanned=report.get("pages_scanned", 0),
            findings_count=len(raw_findings),
        ),
    )


# Tutorials / guides page
@app.get("/tutorials")
def tutorials(request: Request):
    return templates.TemplateResponse("tutorials.html", page_ctx(request))


@app.get("/ai-help")
def ai_help_page(request: Request):
    return templates.TemplateResponse("ai_help.html", page_ctx(request))

from .ai_help import generate_response, build_prompt, call_openai_chat, OPENAI_API_KEY


@app.get("/ai-help/embed")
def ai_help_embed(request: Request):
    return templates.TemplateResponse("ai_help_embed.html", {"request": request})
from .safety import is_text_safe
from .rag import query_rag, ensure_rag
from .rate_limiter import allowed
from .chat_store import add_message, get_history, init_db as init_chat_db
from fastapi import WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse

# active websocket connections (set of WebSocket)
ACTIVE_WS = set()

# ensure chat DB exists
init_chat_db()


@app.post("/api/ask-security")
def ask_security(question: str = Form(...)):
    """
    Minimal POC endpoint: accepts form field 'question' or JSON body with 'question'.
    Returns JSON: { allowed, refused, answer }
    """
    # Rate limit check (per IP)
    from fastapi import Request
    # Note: FastAPI injection of Request is not available here; get client via starlette
    # This function is called with Form only; for a robust implementation, refactor to accept Request.
    # We'll perform a best-effort rate-limit by skipping when Request isn't available.
    try:
        # Attempt to access request via context (not always present)
        # If not available, skip rate limiting.
        import inspect
        for frame in inspect.stack():
            if "request" in frame.frame.f_locals:
                req_obj = frame.frame.f_locals["request"]
                break
        else:
            req_obj = None
    except Exception:
        req_obj = None

    if req_obj is not None:
        if not allowed(req_obj):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

    # Safety check: quick denylist and moderation
    if not is_text_safe(question):
        return {"allowed": False, "refused": True, "answer": "Sorgunuz güvenlik politikalarımız nedeniyle işlenemiyor."}

    # Run RAG retrieval (if available) to provide context
    contexts = query_rag(question, top_k=3)
    context_text = ""
    sources = []
    for c in contexts:
        context_text += c.get("excerpt", "") + "\n\n"
        sources.append(c.get("source"))

    try:
        # Build enhanced prompt including context
        if context_text:
            # Provide context as optional reference but do not force the model to limit itself to it
            prompt = build_prompt(question + "\n\nContext (optional reference):\n" + context_text)
        else:
            prompt = build_prompt(question)

        ai_text = call_openai_chat(prompt) if OPENAI_API_KEY else None
        if ai_text:
            # Return answer (do not append sources to the visible answer)
            return {"allowed": True, "refused": False, "answer": ai_text}

        # fallback to existing generator
        res = generate_response(question)
        # Do not append sources to the visible answer
        return res
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/chat/history")
def api_chat_history(limit: int = 200):
    """Return recent chat messages (chronological)."""
    try:
        msgs = get_history(limit=limit)
        return {"ok": True, "messages": msgs}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.websocket("/ws/chat")
async def websocket_chat(ws: WebSocket):
    await ws.accept()
    ACTIVE_WS.add(ws)
    try:
        while True:
            data = await ws.receive_text()
            # Expect JSON messages
            try:
                obj = json.loads(data)
            except Exception:
                await ws.send_text(json.dumps({"type": "error", "detail": "invalid json"}))
                continue

            typ = obj.get("type")
            if typ == "question":
                q = obj.get("text", "")
                # store user message
                add_message("user", q)
                # broadcast user message to all
                broadcast = {"type": "message", "role": "user", "text": q}
                for c in list(ACTIVE_WS):
                    try:
                        await c.send_text(json.dumps(broadcast))
                    except Exception:
                        pass

                # notify typing
                for c in list(ACTIVE_WS):
                    try:
                        await c.send_text(json.dumps({"type": "typing", "status": True}))
                    except Exception:
                        pass

                # process question in threadpool (blocking calls)
                def process():
                    return generate_response(q)

                res = await run_in_threadpool(process)
                answer = res.get("answer") if isinstance(res, dict) else str(res)
                if not isinstance(answer, str):
                    answer = str(answer)

                # save assistant message
                add_message("assistant", answer)

                # stop typing
                for c in list(ACTIVE_WS):
                    try:
                        await c.send_text(json.dumps({"type": "typing", "status": False}))
                    except Exception:
                        pass

                # broadcast assistant reply
                broadcast = {"type": "message", "role": "assistant", "text": answer}
                for c in list(ACTIVE_WS):
                    try:
                        await c.send_text(json.dumps(broadcast))
                    except Exception:
                        pass

            else:
                await ws.send_text(json.dumps({"type": "error", "detail": "unknown type"}))
    except WebSocketDisconnect:
        pass
    finally:
        try:
            ACTIVE_WS.discard(ws)
        except Exception:
            pass


# ------------------------
# New endpoints: quick scan + stats API
# ------------------------
@app.get("/api/stats")
def api_stats():
    try:
        stats = get_stats()
    except Exception:
        stats = {"total": 0, "xss": 0, "sqli": 0, "last7": 0}
    return stats


@app.get("/api/recent-scans")
def api_recent_scans(limit: int = 5):
    """Home sayfası için en son N tarama kaydını döner (bulgular özet dahil)."""
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, url, scan_type, risk_score, detected, timestamp FROM scans ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 20)),),
        )
        rows = cur.fetchall()
        result = []
        for r in rows:
            det = {}
            try:
                det = json.loads(r["detected"]) if r["detected"] else {}
            except Exception:
                det = {}
            status = "pending" if (isinstance(det, dict) and det.get("status") == "pending") else "done"
            findings = det.get("findings") or [] if isinstance(det, dict) else []
            sev_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            for f in findings:
                if isinstance(f, dict):
                    sev = str(f.get("severity") or "INFO").upper()
                    if sev in sev_counts:
                        sev_counts[sev] += 1
                    else:
                        sev_counts["INFO"] += 1
            result.append({
                "id": r["id"],
                "url": r["url"],
                "scan_type": r["scan_type"],
                "risk_score": r["risk_score"],
                "timestamp": r["timestamp"],
                "status": status,
                "findings_count": len(findings),
                "sev_counts": sev_counts,
            })
        return result
    finally:
        conn.close()


def get_scan_history_for_url(url: str, exclude_id: int | None = None, limit: int = 5) -> list[dict]:
    """Belirli bir URL için önceki tarama kayıtlarını döner (en yeni önce)."""
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        params: list[object] = [url]
        sql = "SELECT id, scan_type, risk_score, detected, timestamp FROM scans WHERE url = ?"
        if exclude_id is not None:
            sql += " AND id != ?"
            params.append(exclude_id)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        cur.execute(sql, params)
        rows = cur.fetchall()
        history: list[dict] = []
        for r in rows:
            status = "done"
            findings_count = 0
            try:
                det = json.loads(r["detected"]) if r["detected"] else {}
                if isinstance(det, dict):
                    if det.get("status") == "pending":
                        status = "pending"
                    f_list = det.get("findings") or []
                    if isinstance(f_list, list):
                        findings_count = len(f_list)
            except Exception:
                pass
            history.append(
                {
                    "id": r["id"],
                    "scan_type": r["scan_type"],
                    "risk_score": r["risk_score"],
                    "status": status,
                    "findings_count": findings_count,
                    "timestamp": r["timestamp"],
                }
            )
        return history
    finally:
        conn.close()


def _run_v4_scan_and_update(
    scan_id: int,
    target_url: str,
    scan_type: str,
    active: bool,
    intrusive: bool,
    concurrency: int,
    auth_cookie: str | None = None,
    scope: str | None = None,
    exclude: str | None = None,
):
    """Arka planda v4 taraması yapar ve scan kaydını günceller. Hata olsa bile sonuç yazılır (pending kalmasın)."""
    orig_target = target_url
    result = None
    risk = None
    print(f"[v4] Arka plan taraması başladı scan_id={scan_id} hedef={target_url}", flush=True)
    try:
        tu = _sanitize_cli_arg(str(target_url).strip())
        if not tu:
            raise ValueError("Geçerli bir hedef URL gerekli.")
        target_url = tu
        auth_cookie = _sanitize_cli_arg(auth_cookie)
        scope = _sanitize_cli_arg(scope)
        exclude = _sanitize_cli_arg(exclude)
    except ValueError as ve:
        result = {
            "seed_url": str(orig_target)[:400],
            "findings": [
                {
                    "id": "SCAN-ERROR",
                    "severity": "LOW",
                    "category": "Parametre",
                    "title": "Geçersiz tarama parametresi",
                    "url": str(orig_target)[:400],
                    "evidence": {"detail": str(ve)},
                }
            ],
        }
        risk = None
    else:
        try:
            project_root = Path(__file__).parent.parent
            v4_scanner_py = project_root / "webscan_pro_v4.py"
            if not v4_scanner_py.exists():
                result = {
                    "seed_url": target_url,
                    "findings": [
                        {
                            "id": "SCAN-ERROR",
                            "severity": "LOW",
                            "category": "Sistem",
                            "title": "webscan_pro_v4.py bulunamadı",
                            "url": target_url,
                            "evidence": {"detail": str(v4_scanner_py)},
                        }
                    ],
                }
            else:
                cmd = [
                    sys.executable,
                    str(v4_scanner_py),
                    "-u",
                    target_url,
                    "--timeout",
                    "8",
                    "--threads",
                    "3",
                    "--rate-limit",
                    "0.1",
                    "--json",
                    "webscan_v4.json",
                ]
                scan_mode = (scan_type or "full").strip().lower()
                if scan_mode not in {"full", "xss", "sqli", "passive"}:
                    scan_mode = "full"
                cmd.extend(["--scan-type", scan_mode])
                if active:
                    cmd.append("--active")
                # Gelişmiş seçenekleri CLI'ye yansıt
                if intrusive:
                    cmd.append("--deep")
                if auth_cookie:
                    cmd.extend(["--auth-cookie", auth_cookie])
                if scope:
                    cmd.extend(["--scope", scope])
                if exclude:
                    cmd.extend(["--exclude", exclude])
                with tempfile.TemporaryDirectory() as td:
                    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
                    proc = subprocess.run(
                        cmd,
                        cwd=td,
                        capture_output=True,
                        text=True,
                        timeout=180,
                        encoding="utf-8",
                        errors="replace",
                        env=env,
                        shell=False,
                    )

                    print(f"[v4] subprocess returncode={proc.returncode} scan_id={scan_id}", flush=True)
                    if proc.returncode != 0:
                        print(f"[v4] STDERR: {(proc.stderr or '')[:1000]}", flush=True)

                    json_path = Path(td) / "webscan_v4.json"
                    print(f"[v4] JSON path: {json_path} exists={json_path.exists()}", flush=True)

                    if json_path.exists():
                        with open(json_path, "r", encoding="utf-8") as f:
                            v4 = json.load(f)
                        try:
                            risk = float(v4.get("summary", {}).get("avg_cvss", 0.0))
                        except Exception:
                            risk = None
                        vulns = v4.get("vulnerabilities", [])
                        findings = []
                        meta = v4.get("meta", {})
                        summary = v4.get("summary", {})
                        # 1) Aktif bulguları ekle
                        for idx, vv in enumerate(vulns, start=1):
                            cat = (vv.get("category") or "").strip()
                            sev = (vv.get("severity") or "INFO").upper()
                            base_id = "GEN"
                            cup = cat.upper()
                            if "SQL" in cup: base_id = "SQLI"
                            elif "XSS" in cup: base_id = "XSS"
                            elif "IDOR" in cup: base_id = "IDOR"
                            elif "SSRF" in cup: base_id = "SSRF"
                            elif "CORS" in cup: base_id = "CORS"
                            elif "COOKIE" in cup: base_id = "COOKIE"
                            elif "HEADER" in cup: base_id = "HEADER"
                            elif "GRAPHQL" in cup: base_id = "GRAPHQL"
                            elif "LFI" in cup or "FILE" in cup: base_id = "LFI"
                            ev = vv.get("evidence") or ""
                            cvss = vv.get("cvss") or {}
                            evidence_dict = {"detail": vv.get("detail") or ""}
                            if cvss:
                                evidence_dict["cvss_score"] = str(cvss.get("score", ""))
                                evidence_dict["cvss_rating"] = str(cvss.get("rating", ""))
                                evidence_dict["cvss_vector"] = str(cvss.get("vector", ""))
                            if ev:
                                evidence_dict["note"] = ev
                            findings.append(
                                {
                                    "id": f"{base_id}-{idx}",
                                    "severity": sev,
                                    "category": cat or "Vulnerability",
                                    "title": vv.get("title") or cat or "Bulgu",
                                    "url": vv.get("url") or v4.get("meta", {}).get("target") or target_url,
                                    "evidence": evidence_dict,
                                }
                            )

                        # 2) Pasif bulguları ve gizli sızıntıları da karta dönüştür
                        passive = v4.get("passive", {}) or {}
                        leaks = passive.get("secret_leaks") or []
                        pfinds = passive.get("findings") or []
                        next_idx = len(findings) + 1
                        for leak in leaks:
                            try:
                                sev = (leak.get("severity") or "INFO").upper()
                                leak_type = leak.get("type") or "Leak"
                                src = leak.get("source") or ""
                                val = leak.get("value") or ""
                                findings.append(
                                    {
                                        "id": f"PASSIVE-LEAK-{next_idx}",
                                        "severity": sev,
                                        "category": f"Pasif Sızıntı - {leak_type}",
                                        "title": f"Gizli bilgi sızıntısı: {leak_type}",
                                        "url": target_url,
                                        "evidence": {
                                            "detail": src,
                                            "value": val,
                                        },
                                    }
                                )
                                next_idx += 1
                            except Exception:
                                continue

                        for pf in pfinds:
                            try:
                                sev = (pf.get("severity") or "INFO").upper()
                                pf_type = pf.get("type") or "Passive"
                                detail = pf.get("detail") or ""
                                findings.append(
                                    {
                                        "id": f"PASSIVE-{next_idx}",
                                        "severity": sev,
                                        "category": f"Pasif Analiz - {pf_type}",
                                        "title": pf_type,
                                        "url": target_url,
                                        "evidence": {"detail": detail},
                                    }
                                )
                                next_idx += 1
                            except Exception:
                                continue

                        # 3) Bilgi amaçlı notları da düşük seviye olarak ekle
                        info_list = v4.get("info") or []
                        for inf in info_list:
                            try:
                                title = inf.get("title") or "Bilgi"
                                detail = inf.get("detail") or ""
                                findings.append(
                                    {
                                        "id": f"INFO-{next_idx}",
                                        "severity": "INFO",
                                        "category": "Bilgi",
                                        "title": title,
                                        "url": target_url,
                                        "evidence": {"detail": detail},
                                    }
                                )
                                next_idx += 1
                            except Exception:
                                continue
                        if not findings:
                            crawled_n = meta.get("crawled", 0)
                            findings.append({
                                "id": "SCAN-SUMMARY", "severity": "INFO", "category": "Tarama Özeti",
                                "title": f"Tarama tamamlandı — {crawled_n} URL tarandı, doğrulanmış bir güvenlik açığı tespit edilmedi",
                                "url": target_url,
                                "evidence": {"detail": f"Taranan URL: {crawled_n}, Form: {meta.get('forms', 0)}"},
                            })
                        result = {
                            "seed_url": target_url, "findings": findings,
                            "v4_meta": meta, "v4_summary": summary, "waf": v4.get("waf", {}),
                            "passive": v4.get("passive", {}), "info": v4.get("info", []),
                            "crawled_urls": v4.get("crawled_urls", []),
                        }
                    else:
                        err_msg = (proc.stderr or proc.stdout or "")[:500] if proc else "Tarayıcı çıktısı alınamadı."
                        result = {
                            "seed_url": target_url,
                            "findings": [{
                                "id": "SCAN-ERROR", "severity": "LOW", "category": "Tarama Çıktısı",
                                "title": "Detaylı tarama tamamlanamadı veya rapor üretilemedi",
                                "url": target_url, "evidence": {"detail": err_msg},
                            }],
                        }
        except Exception as e:
            result = {
                "seed_url": target_url,
                "findings": [
                    {
                        "id": "SCAN-ERROR",
                        "severity": "LOW",
                        "category": "Hata",
                        "title": str(e),
                        "url": target_url,
                        "evidence": {"detail": traceback.format_exc()},
                    }
                ],
            }
            print(f"[v4] Tarama hatası scan_id={scan_id}: {e}", flush=True)
    if result is None:
        result = {"seed_url": target_url, "findings": [{"id": "SCAN-ERROR", "severity": "LOW", "category": "Hata", "title": "Tarama sonucu alınamadı", "url": target_url, "evidence": {"detail": "Beklenmeyen çıkış; sunucu konsolunda [v4] loglarına bakın."}}]}
    if result:
        try:
            result = enrich_findings_in_detected(result, seed_url=target_url)
        except Exception:
            pass
        try:
            update_scan(scan_id, result, risk_score=risk)
            print(f"[v4] Tarama tamamlandı scan_id={scan_id}, bulgular güncellendi", flush=True)
        except Exception as db_err:
            try:
                result["findings"] = result.get("findings", []) + [{"id": "DB-ERR", "severity": "LOW", "category": "Sistem", "title": "Rapor kaydedilemedi", "url": target_url, "evidence": {"detail": str(db_err)}}]
                update_scan(scan_id, result, risk_score=risk)
            except Exception:
                pass


def _run_legacy_quick_scan_and_update(
    scan_id: int,
    target_url: str,
    scan_type: str,
    active: bool,
    intrusive: bool,
    concurrency: int,
):
    """
    webscan_pro_v4 yokken: yedek web_security_scanner veya dahili scan_url.
    Arka plan thread'inde çalışır; sonucu update_scan ile yazar.
    """
    result = None
    risk = None
    project_root = Path(__file__).parent.parent
    legacy_scanner_py = project_root / "web_security_scanner.py"
    try:
        if legacy_scanner_py.exists():
            cmd = [
                sys.executable,
                str(legacy_scanner_py),
                target_url,
                "--max-pages",
                "20",
                "--timeout",
                "8",
                "--out",
                "quickscan",
            ]
            if active or scan_type.lower() in ("xss", "sqli", "full"):
                cmd.append("--active")
            if intrusive:
                cmd.append("--intrusive")
            if concurrency and int(concurrency) > 1:
                cmd.extend(["--concurrency", str(int(concurrency))])

            with tempfile.TemporaryDirectory() as td:
                proc = subprocess.run(
                    cmd,
                    cwd=td,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                )
                json_path = Path(td) / "quickscan_findings.json"
                if json_path.exists():
                    with open(json_path, "r", encoding="utf-8") as f:
                        result = json.load(f)
                        risk = result.get("risk", {}).get("risk_percent")
                else:
                    result = {"stdout": proc.stdout, "stderr": proc.stderr, "returncode": proc.returncode}
                    if proc.stderr:
                        result["traceback"] = proc.stderr
                if isinstance(result, dict) and "risk" in result:
                    rp = float(result.get("risk", {}).get("risk_percent", 0.0))
                    result = {
                        "most_risky_page": {
                            "url": result.get("seed_url", target_url),
                            "confidence": rp / 100.0,
                        },
                        "scanned_pages": result.get("pages_scanned", 0),
                        "findings": result.get("findings", []),
                        "risk_summary": result.get("risk", {}),
                    }
        else:
            if scan_type.lower() == "sqli":
                result = scan_url_sqli(target_url)
            else:
                result = scan_url(target_url)
            if isinstance(result, dict):
                risk = result.get("risk_score") or result.get("score") or None
            if isinstance(result, dict) and "findings" not in result:
                findings_list = []
                active_tests = result.get("active_tests") or []
                if not active_tests:
                    at = result.get("active_test") or result.get("active_result") or None
                    if isinstance(at, dict):
                        active_tests = [at]
                for idx, at in enumerate(active_tests, start=1):
                    if not isinstance(at, dict):
                        continue
                    is_high = at.get("xss_found") or (str(at.get("risk", "")).lower().startswith("high"))
                    f = {
                        "id": f"ACTIVE-XSS-{idx}",
                        "severity": "HIGH" if is_high else "INFO",
                        "category": "Active XSS Test",
                        "title": at.get("risk", "Active test result"),
                        "url": at.get("tested_url") or target_url,
                        "evidence": {"details": at.get("tested_url") or str(at)},
                        "recommendation": "Manuel doğrulama yapın; inputları sanitize edin.",
                    }
                    findings_list.append(f)
                pa = result.get("passive_analysis") or result.get("passive_results") or None
                if isinstance(pa, list):
                    for idx, page in enumerate(pa, start=1):
                        title = page.get("risk", "Passive") if isinstance(page, dict) else "Passive"
                        urlp = page.get("url") if isinstance(page, dict) else target_url
                        conf = page.get("confidence") if isinstance(page, dict) else None
                        f = {
                            "id": f"PASSIVE-{idx}",
                            "severity": "MEDIUM" if conf and conf > 0.5 else "LOW",
                            "category": "Passive Analysis",
                            "title": f"Passive signal - {title}",
                            "url": urlp,
                            "evidence": {"confidence": str(conf) if conf is not None else "N/A"},
                            "recommendation": "Inspect page output and encoding.",
                        }
                        findings_list.append(f)
                if findings_list:
                    result["findings"] = findings_list
    except Exception as e:
        result = {"error": str(e), "traceback": traceback.format_exc()}

    try:
        if isinstance(result, dict):
            result = enrich_findings_in_detected(result, seed_url=target_url)
    except Exception:
        pass

    if not isinstance(result, dict):
        result = {"seed_url": target_url, "findings": [], "error": str(result)}

    rs = None
    if risk is not None:
        try:
            rs = float(risk)
        except (TypeError, ValueError):
            rs = None

    try:
        update_scan(scan_id, result, risk_score=rs)
        print(f"[quick-scan legacy] Tamamlandı scan_id={scan_id}", flush=True)
    except Exception as db_err:
        try:
            result["findings"] = result.get("findings", []) + [
                {
                    "id": "DB-ERR",
                    "severity": "LOW",
                    "category": "Sistem",
                    "title": "Rapor kaydedilemedi",
                    "url": target_url,
                    "evidence": {"detail": str(db_err)},
                }
            ]
            update_scan(scan_id, result, risk_score=rs)
        except Exception:
            pass


def _start_v4_scan_thread(
    scan_id: int,
    target_url: str,
    scan_type: str,
    active: bool,
    intrusive: bool,
    concurrency: int,
    auth_cookie: str | None = None,
    scope: str | None = None,
    exclude: str | None = None,
):
    """Taramayı ayrı bir thread'te başlatır; arka plan görevi hemen döner, tarama gerçekten çalışır."""

    def _safe_run():
        try:
            print(f"[v4] Thread içi başladı scan_id={scan_id}", flush=True)
            _run_v4_scan_and_update(
                scan_id,
                target_url,
                scan_type,
                active,
                intrusive,
                concurrency,
                auth_cookie,
                scope,
                exclude,
            )
            print(f"[v4] Thread içi bitti scan_id={scan_id}", flush=True)
        except Exception as e:
            print(f"[v4] Thread ÇÖKTÜ scan_id={scan_id}: {e}", flush=True)
            print(traceback.format_exc(), flush=True)

    thread = threading.Thread(
        target=_safe_run,
        daemon=True,
        name=f"v4-scan-{scan_id}",
    )
    thread.start()
    print(f"[v4] Thread başlatıldı scan_id={scan_id}", flush=True)


@app.post("/quick-scan")
async def quick_scan(
    request: Request,
    _user: dict = Depends(require_user),
    target_url: str = Form(...),
    scan_type: str = Form("xss"),
    active: str = Form(None),
    intrusive: str = Form(None),
    concurrency: int = Form(1),
    auth_cookie: str | None = Form(None),
    scope: str | None = Form(None),
    exclude: str | None = Form(None),
):
    """
    Önce DB'ye pending kayıt; tarama threading.Thread içinde. İstek anında döner (subprocess.run yok).
    """
    from fastapi.responses import RedirectResponse

    print(f"[quick-scan] İstek geldi: {target_url}", flush=True)

    try:
        target_url = _sanitize_cli_arg(str(target_url).strip())
        if not target_url:
            raise ValueError("Geçerli hedef URL gerekli.")
        scan_type = (scan_type or "xss").strip().lower()
        if scan_type not in {"full", "xss", "sqli", "passive"}:
            scan_type = "full"
        active_enabled = _as_form_bool(active)
        intrusive_enabled = _as_form_bool(intrusive)
        auth_cookie = _sanitize_cli_arg(auth_cookie)
        scope = _sanitize_cli_arg(scope)
        exclude = _sanitize_cli_arg(exclude)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    project_root = Path(__file__).parent.parent
    v4_scanner_py = project_root / "webscan_pro_v4.py"

    print(f"[quick-scan] v4 path: {v4_scanner_py}", flush=True)
    print(f"[quick-scan] v4 exists: {v4_scanner_py.exists()}", flush=True)

    pending = {
        "status": "pending",
        "findings": [],
        "message": "Tarama arka planda sürüyor, sayfa kısa süre içinde güncellenecek.",
        "started_at": datetime.utcnow().isoformat(),
    }

    try:
        scan_id = record_scan(target_url, scan_type, None, pending)
        print(f"[quick-scan] scan_id={scan_id}", flush=True)
    except Exception as e:
        print(f"[quick-scan] record_scan HATA: {e}", flush=True)
        scan_id = None

    if not scan_id:
        print("[quick-scan] scan_id yok, erken dönüş", flush=True)
        return templates.TemplateResponse(
            "ai_xss_scan.html",
            page_ctx(request, result=None, text_result=None, error="Tarama kaydı oluşturulamadı."),
        )

    if v4_scanner_py.exists():
        print("[quick-scan] v4 thread başlatılıyor", flush=True)
        _start_v4_scan_thread(
            scan_id,
            target_url,
            scan_type,
            active_enabled,
            intrusive_enabled,
            concurrency,
            auth_cookie or None,
            scope or None,
            exclude or None,
        )
    else:
        print("[quick-scan] legacy thread başlatılıyor", flush=True)
        threading.Thread(
            target=_run_legacy_quick_scan_and_update,
            args=(scan_id, target_url, scan_type, active_enabled, intrusive_enabled, concurrency),
            daemon=True,
            name=f"legacy-scan-{scan_id}",
        ).start()

    return RedirectResponse(url=f"/bulgular?id={scan_id}", status_code=303)


@app.get("/bulgular")
def show_findings(request: Request, id: int | None = None, user: dict = Depends(require_user)):
    if id is None:
        return templates.TemplateResponse("findings.html", page_ctx(request, user=user, scan=None, history=[]))
    try:
        conn = get_db_conn()
        cur = conn.cursor()
        cur.execute("SELECT id, url, scan_type, risk_score, detected, timestamp FROM scans WHERE id = ?", (id,))
        row = cur.fetchone()
        conn.close()
        if not row:
            return templates.TemplateResponse("findings.html", page_ctx(request, user=user, scan=None, history=[]))
        detected = {}
        try:
            detected = json.loads(row["detected"]) if row["detected"] else {}
        except Exception:
            detected = {"error": "detected JSON parse error"}
        # Eski kayıtlarda "findings" olmayabilir; her zaman liste olmalı
        if "findings" not in detected or detected["findings"] is None:
            detected["findings"] = []
        # Bulgu yoksa bile tek bir özet kartı ekle (sayfa boş kalmasın) — pending ise ekleme
        if not detected["findings"] and isinstance(detected, dict) and detected.get("status") != "pending":
            detected["findings"] = [
                {
                    "id": "SCAN-SUMMARY",
                    "severity": "INFO",
                    "category": "Tarama Özeti",
                    "title": "Bu taramada doğrulanmış bir güvenlik açığı tespit edilmedi.",
                    "url": row["url"],
                    "evidence": {"detail": "Not: Otomatik taramalar yanlış negatif verebilir; kritik sistemlerde manuel doğrulama önerilir."},
                }
            ]
        # enrich if necessary
        try:
            detected = enrich_findings_in_detected(detected, seed_url=row["url"])
        except Exception:
            pass
        # Şablonda .items() güvenle kullanılsın diye evidence her zaman dict yap
        for f in detected.get("findings") or []:
            if isinstance(f, dict) and not isinstance(f.get("evidence"), dict):
                f["evidence"] = {"detail": str(f.get("evidence") or "")} if f.get("evidence") else {}
        scan = {
            "id": row["id"],
            "url": row["url"],
            "scan_type": row["scan_type"],
            "risk_score": row["risk_score"],
            "detected": detected,
            "timestamp": row["timestamp"],
        }
        history = get_scan_history_for_url(row["url"], exclude_id=row["id"], limit=5)
        return templates.TemplateResponse("findings.html", page_ctx(request, user=user, scan=scan, history=history))
    except Exception as e:
        return templates.TemplateResponse(
            "findings.html", page_ctx(request, user=user, scan=None, history=[], error=str(e))
        )


@app.get("/api/scan-status")
def api_scan_status(id: int):
    """Tarama durumunu döner (debug ve sayfa yenileme mantığı için)."""
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, url, detected FROM scans WHERE id = ?", (id,))
        row = cur.fetchone()
        if not row:
            return {"error": "scan_not_found", "id": id}
        detected = {}
        try:
            detected = json.loads(row["detected"]) if row["detected"] else {}
        except Exception:
            detected = {}
        status = "pending" if detected.get("status") == "pending" else "done"
        findings = detected.get("findings") or []
        started_at = detected.get("started_at") if isinstance(detected, dict) else None
        elapsed_seconds = None
        if started_at:
            try:
                started_dt = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
                elapsed_seconds = max(0, int((datetime.utcnow() - started_dt.replace(tzinfo=None)).total_seconds()))
            except Exception:
                elapsed_seconds = None
        return {
            "id": row["id"],
            "url": row["url"],
            "status": status,
            "findings_count": len(findings) if isinstance(findings, list) else 0,
            "started_at": started_at,
            "elapsed_seconds": elapsed_seconds,
        }
    finally:
        conn.close()


@app.post("/api/scan-retry")
def api_scan_retry(background_tasks: BackgroundTasks, id: int):
    """Pending bir taramayı yeniden arka planda çalıştırır (ilk çalışma çökmüşse)."""
    conn = get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, url, scan_type, detected FROM scans WHERE id = ?", (id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Tarama bulunamadı")
        detected = {}
        try:
            detected = json.loads(row["detected"]) if row["detected"] else {}
        except Exception:
            pass
        if detected.get("status") != "pending":
            return {"ok": True, "message": "Tarama zaten tamamlanmış; sayfayı yenileyin."}
        url = row["url"]
        scan_type = row["scan_type"] or "full"
        # Restart marker (helps UI show fresh elapsed time)
        try:
            detected = {
                "status": "pending",
                "findings": [],
                "message": "Tarama yeniden başlatıldı, sayfa kısa süre içinde güncellenecek.",
                "started_at": datetime.utcnow().isoformat(),
            }
            update_scan(row["id"], detected, risk_score=None)
        except Exception:
            pass
        # İlk taramadaki gelişmiş parametreleri pending kaydından okumak isterseniz
        # detected içine ekleyebilirsiniz; şu an yeniden başlatmada varsayılanları kullanıyoruz.
        # BackgroundTasks bazı ortamlarda çalışmadan kesilebilir; thread'i hemen başlat.
        try:
            _start_v4_scan_thread(row["id"], url, scan_type, False, 3, None, None, None)
        except Exception:
            # Son çare: background task
            try:
                background_tasks.add_task(_start_v4_scan_thread, row["id"], url, scan_type, False, 3, None, None, None)
            except Exception:
                pass
        return {"ok": True, "message": "Tarama yeniden başlatıldı. Sayfa kısa süre içinde güncellenecek."}
    finally:
        conn.close()


class SandboxRequest(BaseModel):
    language: str
    code: str


@app.post("/api/sandbox/execute", dependencies=[Depends(admin_required)])
def sandbox_execute(req: SandboxRequest):
    # Basic protections
    if not isinstance(req.language, str) or not isinstance(req.code, str):
        raise HTTPException(status_code=400, detail="Invalid payload")
    if len(req.code.encode("utf-8")) > 8 * 1024:
        raise HTTPException(status_code=400, detail="Code too large")

    # Try to run inside docker runner if available
    docker_image = "xss_sandbox_image"
    payload = {"lang": "py" if req.language.lower().startswith("py") else "js", "code": req.code}

    # first attempt: docker run with stdin JSON to runner
    try:
        # Build docker run command with resource limits and security options
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-i",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "64",
            "--memory",
            "128m",
            "--cpus",
            "0.5",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,size=16m",
            docker_image,
        ]

        # If a seccomp profile exists in project, pass it (absolute path)
        seccomp_path = Path(__file__).parent / "sandbox" / "seccomp_profile.json"
        if seccomp_path.exists():
            docker_cmd[8:8] = ["--security-opt", f"seccomp={str(seccomp_path)}"]

        proc = subprocess.run(
            docker_cmd,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=8,
        )
        if proc.returncode == 0:
            try:
                out = json.loads(proc.stdout.strip())
            except Exception:
                out = {"stdout": proc.stdout, "stderr": proc.stderr, "returncode": proc.returncode}
            # log run
            _log_sandbox_run(req.language, req.code, out)
            return out
        else:
            # Fall back to local runner
            pass
    except FileNotFoundError:
        # Docker not available
        pass
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Sandbox timeout")
    except Exception as e:
        # continue to fallback
        pass

    # Yerel çalıştırma izole değildir; yalnız açıkça istenirse kullanılır.
    if os.getenv("ALLOW_LOCAL_SANDBOX") != "1":
        raise HTTPException(
            status_code=503,
            detail="Sandbox kullanılamıyor: Docker çalışmıyor veya xss_sandbox_image imajı oluşturulmamış.",
        )

    # Fallback: run local runner.py (best-effort)
    try:
        runner_path = Path(__file__).parent / "sandbox" / "runner.py"
        if not runner_path.exists():
            raise HTTPException(status_code=500, detail="Runner not available")
        proc = subprocess.run(
            [sys.executable, str(runner_path)],
            input=json.dumps({"lang": payload["lang"], "code": payload["code"]}),
            capture_output=True,
            text=True,
            timeout=8,
        )
        try:
            out = json.loads(proc.stdout.strip())
        except Exception:
            out = {"stdout": proc.stdout, "stderr": proc.stderr, "returncode": proc.returncode}
        _log_sandbox_run(req.language, req.code, out)
        return out
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Sandbox timeout")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


def _log_sandbox_run(language: str, code: str, result: dict):
    try:
        logs_dir = Path(__file__).parent / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        log_file = logs_dir / "sandbox_runs.json"
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "language": language,
            "code_snippet": (code[:200] + "...") if len(code) > 200 else code,
            "result": result,
        }
        if log_file.exists():
            with open(log_file, "r", encoding="utf-8") as f:
                arr = json.load(f)
        else:
            arr = []
        arr.append(entry)
        with open(log_file, "w", encoding="utf-8") as f:
            json.dump(arr, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

# ======================
# LOG DASHBOARD
# ======================
LOG_FILE = os.path.join(
    os.path.dirname(__file__),
    "logs",
    "scan_logs.json"
)

@app.get("/logs", response_class=HTMLResponse)
def view_logs(request: Request):
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            logs = json.load(f)
    except Exception:
        logs = []

    return templates.TemplateResponse(
        "logs.html",
        page_ctx(request, logs=logs),
    )
from fastapi.responses import StreamingResponse
from .pdf_export import generate_scan_pdf, generate_logs_pdf


@app.get("/export/pdf")
def export_scan_pdf(target_url: str):
    result = scan_url(target_url)
    pdf = generate_scan_pdf(result)

    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": "attachment; filename=xss_scan_report.pdf"
        }
    )


@app.get("/export/logs/pdf")
def export_logs_pdf():
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            logs = json.load(f)
    except Exception:
        logs = []

    pdf = generate_logs_pdf(logs)

    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": "attachment; filename=xss_logs_report.pdf"
        }
    )


# ======================
# TEST ENDPOINT (SQLi)
# ======================
@app.get("/sqli-test", response_class=HTMLResponse)
def sqli_test(id: str = "1"):
    suspicious = re.search(r"(\bunion\b|\bsleep\b|pg_sleep|--|/\*|\*/|'|\bor\b\s+1=1)", id, re.I)
    if suspicious:
        if re.search(r"sleep|pg_sleep", id, re.I):
            time.sleep(3)
        return HTMLResponse(
            f"""
            <html>
              <body>
                <h1>SQL Error</h1>
                <p>SQLSTATE[42000]: Syntax error or access violation: 1064</p>
                <p>Input: {id}</p>
              </body>
            </html>
            """
        )

    return HTMLResponse(
        f"""
        <html>
          <body>
            <h1>Product</h1>
            <p>Product ID: {id}</p>
          </body>
        </html>
        """
    )
