# XSS AI Detector

Web uygulamalarındaki XSS ve SQLi gibi güvenlik risklerini tespit etmeye yardımcı olan, FastAPI tabanlı bir araç. Bilgisayar mühendisliği bitirme projesi olarak geliştirildi.

> **Uyarı:** Yalnız kendi sistemlerinizde veya yazılı izniniz olan hedeflerde kullanın. Uygulama yerel kullanım içindir, internete açmayın: bazı tarama ve log sayfaları oturum istemez, `/sqli-test` ise test amacıyla bilerek açıklı bırakılmıştır.

## Gereksinimler
- Python 3.12 (bu sürümle denendi)
- (Opsiyonel) virtualenv / venv

## Kurulum
1. Depoyu klonlayın veya dosyaları bir klasöre koyun.
2. Sanal ortam oluşturun ve etkinleştirin:

```bash
python -m venv .venv
# Windows
.venv\\Scripts\\activate
# macOS / Linux
source .venv/bin/activate
```

3. Gerekli paketleri yükleyin:

```bash
pip install -r requirements.txt
```

4. İlk admin hesabı için parola belirleyin (varsayılan parola yoktur):

```bash
# Windows PowerShell
$env:PANEL_PASSWORD = "guclu-bir-parola"
# macOS / Linux
export PANEL_PASSWORD="guclu-bir-parola"
```

Uygulamayı açıp `ADMIN_EMAIL` ve bu parolayla ilk girişi yaptığınızda admin hesabı oluşur. Bu, yalnız henüz hiç kullanıcı yokken çalışır. Veri tabanı tabloları açılışta otomatik oluşturulur.

## Ortam Değişkenleri

| Değişken | Açıklama |
|---|---|
| `ADMIN_EMAIL` | İlk admin hesabının e-postası (varsayılan `admin@example.com`) |
| `PANEL_PASSWORD` | İlk admin hesabının parolası; tanımlı değilse hesap oluşturulmaz |
| `ADMIN_TOKEN` | Kod sandbox'ı için zorunlu token |
| `OPENAI_API_KEY` | İsteğe bağlı; yoksa yardım sohbeti hazır yanıtlarla çalışır |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | İsteğe bağlı e-posta ayarları |

## Çalıştırma (geliştirme)
Uvicorn ile uygulamayı başlatın:

```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Arayüz: http://127.0.0.1:8000/ veya http://127.0.0.1:8000/home

## Önemli Endpoint'ler
- `GET /api/stats` — JSON olarak istatistikler döner (toplam tarama, XSS/SQLi sayıları, son 7 gün vb.). (DB sorguları ile doldurulur)
- `POST /quick-scan` — Ana sayfadaki "Hızlı tarama" formundan çağrılır; form verisi ile tarama başlatır, sonucu kaydeder ve yönlendirir.
- `GET /scan?target_url=...` — URL ile hızlı tarama yapar (senkron).
- `GET /ai-xss-scan?target_url=...` — AI destekli XSS taraması sayfasını döner / hedef URL ile tarama yapar.
- `POST /ai-xss-text` — Formdan gelen text'i AI ile analiz edip sonuç döner.
- `GET /ai-sqli-scan?target_url=...` — AI destekli SQLi taraması.
- `POST /ai-sqli-text` — Metin bazlı SQLi analiz endpoint'i.
- `GET /export/pdf?target_url=...` — Tarama raporunu PDF olarak indirir.
- `GET /export/logs/pdf` — Kayıtlı logların PDF raporu.
- `GET /logs` — Tarama loglarını gösteren dashboard (HTML).

Not: Projedeki `backend/main.py` içinde birçok eğitim/yardım sayfası ve test endpoint'ler (örn. `/sqli-test`) bulunmaktadır.

## Veritabanı ve Loglar
- Varsayılan olarak SQLite kullanılır. DB başlatma ve migration için `backend/init_db.py` kullanın.
- Tarama kayıtları ve paneller `backend/logs/scan_logs.json` (veya aynı dizindeki DB dosyası) içinde saklanabilir; uygulamadaki LOG_FILE ayarlarına bakın.

## Geliştirme Notları
- Statik dosyalar: `backend/static/` — CSS, JS, görüntüler
- Şablonlar: `backend/templates/`
- Model, analiz ve tarama fonksiyonları `backend/` altında (`scanner.py`, `xss_active_check.py`, `sqli_active_check.py`, vb.)

## Yardım / Sorun Bildirme
Konfigürasyon veya çalışma sırasında sorun yaşarsanız repo sahibiyle iletişime geçin veya issue açın.

