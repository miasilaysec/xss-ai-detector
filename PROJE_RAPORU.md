# Web Güvenlik Tarayıcı Projesi – Ne Yaptık?

Bu rapor, bu projede yapılan geliştirmeleri ve çıktıları özetler.

---

## 1. Projenin Amacı

- Verilen bir web sitesi URL’sini tarayıp **pasif ve (isteğe bağlı) aktif** güvenlik kontrolleri yapmak  
- Bulguları **Türkçe, okunabilir raporlara** (JSON, MD, HTML) dönüştürmek  
- Raporları **“Bulgular” sayfasında** göstermek; filtreleme, severity (HIGH/MEDIUM/LOW/INFO) ve “Ne yapmalı?” önerileriyle kullanıcı dostu sunmak  

**Önemli:** Tarama yalnızca **izinli / kendi sistemlerinizde** kullanılmalıdır.

---

## 2. Yapılan İşler (Özet)

### 2.1 Tarayıcı script: `web_security_scanner.py`

- **Pasif kontroller:** Güvenlik header’ları (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), TLS/SSL (sertifika, eski TLS/cipher uyarıları), Set-Cookie bayrakları (Secure, HttpOnly, SameSite), hassas veri pattern taraması (AWS key, private key, email vb. – raporda maskeli), dizin listeleme, mixed content, cache-control.
- **Aktif testler (CLI ile açılır):** URL parametrelerinde SQLi (error-based), XSS (reflected), open redirect; formlarda benzer testler. Varsayılan **kapalı**; `--active` / `--intrusive` ile açılır.
- **Diğer:** Retry/backoff, basit paralel crawl (`--concurrency`), hassas veri maskesi (raporda tam secret yazmama), thread-safe bulgu toplama, `normalize_url` ve cookie parse iyileştirmeleri.

**Çıktılar:** `<prefix>_findings.json`, `<prefix>_rapor.md` (HTML raporu kısmen sadeleştirilmiş haliyle).

### 2.2 Backend (FastAPI): `backend/main.py`

- **POST /quick-scan:** Anasayfadaki formdan gelen URL + tarama türü (XSS/SQLi/Tam/Pasif) ve opsiyonel `active`/`intrusive`/`concurrency`.  
  - Mümkünse `web_security_scanner.py` subprocess ile çalıştırılır; çıktı JSON okunur.  
  - Bulgular `enrich_findings_in_detected()` ile “Ne demek?” / “Ne yapmalı?” metinleri eklenir; tek satır metin için `friendly_action_single` üretilir.  
  - Tarama veritabanına (scans) kaydedilir; kullanıcı **303 redirect** ile `/bulgular?id=<scan_id>` sayfasına yönlendirilir.
- **GET /bulgular?id=...:** Kayıtlı tarama sonucunu gösterir; yoksa “Tarama kaydı bulunamadı”. Aynı enrichment (friendly_summary, friendly_action, friendly_action_single) burada da uygulanır.
- **Güvenlik / hata:** `import sys` eklendi (name 'sys' is not defined hatası giderildi). Hata durumunda template’e `error` ve gerekirse traceback verilir; `most_risky_page` yoksa template’e güvenli, normalleştirilmiş `template_result`/`template_error` verilir (Jinja hatası önlenir).

### 2.3 Anasayfa ve “Hızlı Tarama” formu

- **backend/templates/home.html:**  
  - “Hızlı Tarama Aracı” formu: hedef URL, tarama türü (Tam/Pasif/XSS/SQLi), “Aktif”/“İntrusive” checkbox’ları, Concurrency sayısı, “Tara” butonu.  
  - Açık grafik (scanChart) kaldırıldı; matrix arka plan korundu.

### 2.4 Bulgular sayfası: `backend/templates/findings.html`

- **GET /bulgular?id=34 gibi:** Hedef URL, tarih, “Filtrele” (HIGH/MEDIUM/LOW/INFO checkbox’ları), toplam bulgu sayısı.  
- Her bulgu kartında: başlık, **severity badge (renkli: kırmızı/sarı/mavi/gri)**, URL (kutucuk içinde, taşma yok), evidence listesi, “Ne demek bu?” / “Ne yapmalı?” (tek satır veya boşluksuz metin; `friendly_action_single` tercih edilir).  
- CSS: kartlar grid, hover, severity’ye göre border; “Ne yapmalı?” metni sola hizalı, maddeler arası boşluk azaltıldı / tek satır metin kullanıldı.  
- Filtreleme: checkbox değişince kartlar show/hide, sayı güncellenir (JS).

### 2.5 Sonuç sayfası (fallback): `backend/templates/ai_xss_scan.html`

- Quick-scan redirect olmazsa (örn. DB yazılamadığında) sonuç burada gösterilir.  
- Hata banner’ı; “Bulgular” bölümü benzer kart yapısı (severity, URL, evidence, “Ne demek?” / “Ne yapmalı?”).  
- Traceback artık raporlarda gereksiz yere gösterilmiyor; güvenlik için sadece gerektiğinde.

### 2.6 Bulgu zenginleştirme (Türkçe açıklamalar)

- **enrich_findings_in_detected():**  
  - Eksikse her bulguya `friendly_summary` (“Ne demek bu?”) ve `friendly_action` (adım adım “Ne yapmalı?”) atanır.  
  - ID/title’a göre kategoriler: NO-HTTPS, ENV, MIXED, COOKIE, SQLI, XSS, PATH-SCAN, CSP, TLS, CORS/API.  
  - `friendly_action` normalize edilir (fazla boş satır birleştirilir, trim).  
  - Tek satır metin: `friendly_action_single` = tüm satırlar boşlukla birleştirilir (raporda “cümleler ard arda” için).

---

## 3. Kullanım

- **Tarayıcı (komut satırı):**  
  `python web_security_scanner.py https://hedef.com --max-pages 30 [--active] [--delay 0.3] [--out rapor]`
- **Web arayüzü:** Anasayfada URL girip “Tara” → tarama biterken **/bulgular?id=&lt;id&gt;** sayfasına yönlendirilirsiniz; orada filtreleme ve kartlar görünür.

---

## 4. Güvenlik Düzenlemeleri (Sitede Yapılanlar)

- **ID ile erişim:** `/bulgular?id=35` gibi ID’ler tahmin edilebilir. İleride isteğe bağlı token veya oturum bazlı erişim eklenebilir.  
- **Traceback:** Artık hata sayfalarında gereksiz traceback gösterilmiyor; bilgi sızıntısı azaltıldı.  
- **Hassas veri:** Raporda hassas bulgular maskelenir (varsayılan); `--keep-secrets` ile kapatılabilir.

---

## 5. Üretilen Dosyalar

| Dosya | Açıklama |
|--------|-----------|
| `<prefix>_findings.json` | Tüm bulgular, risk özeti, hatalar. |
| `<prefix>_rapor.md` | Metin raporu. |
| Veritabanı `scans` | Her quick-scan kaydı; `/bulgular?id=` ile okunur. |

---

## 6. Kısa Teknik Özet

- **Frontend:** Bulgular sayfası (filtreleme, severity renkleri, “Ne yapmalı?” tek satır).  
- **Backend:** quick-scan → enrich → DB → redirect; `/bulgular` ile kayıt okuma ve tekrar enrich.  
- **Scanner:** Pasif + opsiyonel aktif testler, retry, thread-safe bulgu toplama, secret maskesi.

Bu doküman “biz burada ne yaptık?” sorusuna cevap olarak kullanılabilir; gerektiğinde güncellenebilir.
