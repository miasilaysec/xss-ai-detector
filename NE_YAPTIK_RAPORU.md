# Proje Raporu: Burada Ne Yaptık?

Bu dokümanda **XSS AI Detector / Web Güvenlik Tarayıcı** projesinde neler yaptığımız, hangi özelliklerin eklendiği ve sistemin nasıl çalıştığı özetlenmektedir.

---

## 1. Projenin Amacı

- Kullanıcıların **bir web sitesi adresi (URL) girerek** güvenlik taraması yapabilmesi.
- Tarama sonuçlarının **anlaşılır**, **güvenli** ve **tek sayfada** sunulması.
- Hem **pasif** (başlıklar, TLS, cookie, CSP vb.) hem **aktif** (XSS, SQLi, LFI, CORS, IDOR vb.) kontrollerin tek yerden tetiklenebilmesi.

Yani: **“URL gir → Tara → Bulguları gör ve anla”** akışını sağlayan bir web güvenlik tarayıcı uygulaması geliştirdik.

---

## 2. Genel Akış: Kullanıcı Ne Yapıyor?

1. **Anasayfada** hedef URL’yi ve (isteğe bağlı) tarama türünü, aktif/intrusive ayarlarını giriyor; gerekirse auth cookie, scope, exclude gibi gelişmiş parametreleri ekliyor.
2. **“Tara”** (Hızlı Tarama) butonuna basıyor.
3. Sistem hemen bir tarama kaydı oluşturup kullanıcıyı **Bulgular** sayfasına yönlendiriyor.
4. Tarama **arka planda** devam ediyor; sayfa “Tarama arka planda sürüyor” mesajı ve isteğe bağlı otomatik yenileme ile güncelleniyor.
5. Tarama bitince **tüm bulgular** (zafiyetler, pasif bulgular, bilgi notları) kartlar halinde listeleniyor; kullanıcı seviyeye göre filtreleyip “Ne demek bu?” açıklamalarıyla anlamını öğreniyor.

---

## 3. Neler Yaptık? (Özellikler ve İyileştirmeler)

### 3.1 Web Tarayıcı Entegrasyonu (WebScan Pro v4)

- Proje köküne **WebScan Pro v4** script’i eklendi; SQLi, XSS, LFI, SSTI, SSRF, CORS, IDOR, dizin taraması, GraphQL, parametre fuzz, WAF tespiti, pasif tarama, CVSS skorlama ve JSON/HTML rapor üretimi destekleniyor.
- **Hızlı Tarama** bu script ile yapılıyor: subprocess ile çalıştırılıyor, JSON raporu okunup uygulamanın “findings” formatına çevriliyor ve veritabanına yazılıyor; sonuçlar **Bulgular** sayfasında gösteriliyor.
- Böylece tek arayüzden hem pasif hem aktif, isteğe bağlı derin tarama yapılabiliyor.

### 3.2 Bulgular Sayfası ve Boş/Hata Durumları

- Bulgular sayfasının **hiç bulgu göstermemesi** veya **hata alması** durumları giderildi:
  - Eski/boş kayıtlarda `findings` yoksa boş liste atanıyor; bulgu olmasa bile “Tarama Özeti” kartı ile bilgi veriliyor.
  - v4 script hata verirse “Detaylı tarama tamamlanamadı” kartı ve mümkünse hata çıktısı gösteriliyor.
  - Her bulgu için `evidence` alanı güvenli şekilde (dict) kullanılıyor; şablon hataları önlendi.

### 3.3 Arka Plan Taraması ve Kullanıcı Deneyimi

- Tarama 5–10 dakika sürebildiği için **senkron bekleme** kaldırıldı; **asenkron (arka plan) tarama** eklendi:
  - İstek gelince önce “pending” kayıt oluşturuluyor, kullanıcı hemen **Bulgular** sayfasına yönlendiriliyor.
  - Asıl tarama **BackgroundTasks** ve thread ile arka planda çalışıyor; bittiğinde aynı kayıt güncelleniyor.
  - Bulgular sayfasında “Tarama arka planda sürüyor” mesajı ve **periyodik polling** ile tarama bitince sayfa bir kez yenilenip sonuçlar listeleniyor.
- Böylece kullanıcı uzun süre boş ekranda beklemiyor; sonuçlar kalıcı şekilde görünüyor.

### 3.4 Windows Uyumluluğu

- Windows’ta subprocess ve Unicode (banner, log) hataları giderildi: script’te UTF-8 ve hata yakalama, backend’de `PYTHONIOENCODING=utf-8` ve `encoding="utf-8"`, `errors="replace"` kullanımı. Böylece Windows’ta da tarama sorunsuz tamamlanıp rapor üretiliyor.

### 3.5 Gelişmiş Tarama Parametreleri (Arayüz)

- Anasayfadaki Hızlı Tarama formuna **Auth cookie**, **Scope**, **Exclude** alanları eklendi; backend bu değerleri v4 CLI’ye (`--auth-cookie`, `--scope`, `--exclude`) iletiyor. Kimlikli tarama, kapsam sınırı ve hariç tutulan path’ler arayüzden verilebiliyor.

### 3.6 Pasif Bulgular ve Bilgi Notları

- v4 çıktısındaki **pasif bulgular** (secret_leaks, passive findings) ve **info** (bilgi notları) da Bulgular sayfasına eklendi; X-Powered-By, CSRF token eksikliği, robots/sitemap gibi tespitler tek sayfada listeleniyor.

### 3.7 “Ne Demek Bu?” Açıklamaları

- Her bulgu kartında **“Ne demek bu?”** bölümü, bulgu türüne göre (HTTPS, .env, mixed content, cookie, SQLi, XSS, path tarama, CSP, TLS, CORS, CSRF vb.) **Türkçe**, anlaşılır açıklamalarla dolduruldu: ne olduğu, nereden kaynaklandığı, riski. Kullanıcı sadece “ne bulundu” değil “bu ne anlama geliyor” bilgisini de okuyabiliyor.

### 3.8 Tarama Geçmişi (Önceki Taramalar)

- Aynı URL için **önceki taramalar** Bulgular sayfasında “Bu URL için önceki taramalar” kutusunda listeleniyor; id, tarih, tür, risk skoru, durum ve bulgu sayısı gösteriliyor. Eski sonuçlara tek tıkla erişim sağlanıyor.

### 3.9 Arayüz Sadeleştirmesi

- Kullanıcı talebiyle bulgu kartlarındaki **“Ne yapmalı?”** bölümü kaldırıldı. Kartlarda artık başlık, seviye (badge), etkilenen URL, kanıt listesi ve “Ne demek bu?” açıklaması yer alıyor.

### 3.10 Teknik Düzeltmeler

- **500 hatası (most_risky_page):** Quick-scan sonucu şablona verilirken eksik alanlar için result normalize edildi; artık template hata vermiyor.
- **`sys` tanımsız hatası:** `backend/main.py` içinde `import sys` eklendi.
- Bulgular sayfasında **CRITICAL** seviyesi ve severity filtreleri desteklendi; hassas içerik (örn. .env) raporda maskeleniyor.

---

## 4. Önemli Dosyalar

| Dosya | İşlev |
|-------|--------|
| `backend/main.py` | Quick-scan, bulgular, arka plan taraması, v4 entegrasyonu, zenginleştirme, tarama geçmişi, API’ler |
| `backend/templates/findings.html` | Bulgular sayfası: kartlar, filtreler, pending mesajı, polling, önceki taramalar |
| `backend/templates/home.html` | Anasayfa ve Hızlı Tarama formu (URL, tarama türü, auth cookie, scope, exclude) |
| `webscan_pro_v4.py` | CLI tarayıcı (pasif + aktif); subprocess ile çağrılıyor |

---

## 5. Sonuç

Bu projede **web güvenlik taramasını** tek bir web arayüzünden başlattık; sonuçları **arka planda** hesaplatıp **tek bir Bulgular sayfasında** anlaşılır kartlar ve “Ne demek bu?” açıklamalarıyla sunduk. Pasif ve aktif bulgular, tarama geçmişi, gelişmiş parametreler ve Windows uyumluluğu ile kullanılabilir bir **web güvenlik tarayıcı** ortaya çıktı.

Daha teknik detay için: **RAPOR_ENTEGRASYON_OZETI.md** dosyasına bakabilirsiniz.
