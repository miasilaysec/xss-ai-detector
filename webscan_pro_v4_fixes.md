# WebScan Pro v4 — Kod İncelemesi ve Düzeltmeler

## Genel değerlendirme
Kod yapısı sağlam, modüller tutarlı. Aşağıdaki noktalar düzeltilirse daha güvenilir ve performanslı olur.

---

## 1. SSTI — Tuple yapısı ve beklenen değerler

**Sorun:** Bazı payload'lar 3 elemanlı `(payload, expected, engine)` değil veya `expected` çıktıda gerçekten yok (örn. `"SECRET"`, `"class"`).

**Öneri:** Sadece gerçekten sayı/string dönen payload'ları 3’lü tuple ile kullan; diğerlerini ya 2’li `(payload, expected)` yap ya da `expected`’i daha genel bir imza yap (örn. `"config"`, `"uid="`).

```python
# Örnek: İmza tabanlı beklenen değerler
("{{config.items()}}", "config", "Jinja2 Config Leak"),  # "config" çıktıda geçer
("[[${''.class}]]", "class", "Thymeleaf"),               # "class" geçer
```

Ayrıca döngüde tuple unpacking hata verirse diye güvenli açılım:

```python
for item in SSTI_PAYLOADS:
    if len(item) == 3:
        pl, expected, engine = item
    else:
        pl, expected = item[0], item[1]
        engine = "Unknown"
```

---

## 2. IDOR — test_url oluşturma ve URL encoding

**Sorun:** `test_url` elle string birleştiriliyor; parametre değerlerinde `&`, `=` olursa URL bozulur.

**Öneri:** `urlencode` kullan:

```python
from urllib.parse import urlencode

# test_url oluşturma
test_params = {k: (v[0] if isinstance(v, list) else v) for k, v in params.items()}
test_params[param] = str(test_id)
test_url = base + '?' + urlencode(test_params)
r = self.request(test_url)
```

---

## 3. Host Header Injection — Yinelenen rapor ve false positive

**Sorun:** Önce “Yansıma”, sonra “Poisoning” için iki ayrı kontrol var; ikincisi `evil_host in r.text` ile herhangi bir sayfada geçen kelimeyi (örn. “localhost”) zafiyet sayabilir.

**Öneri:** Poisoning’i sadece Host’un gerçekten kullanıldığı yerlerde (Location, link, redirect) kontrol et; yansıma zaten raporlandıysa tekrar ekleme:

```python
# Sadece bir kez raporla; "reflection" yeterli
if evil_host in r.text and (not original or evil_host not in original.text):
    self.add_vuln('Host Header Injection', 'MEDIUM', ...)
    break
# Ayrıca Location header'da yansıma varsa HIGH
loc = r.headers.get('Location', '')
if evil_host in loc:
    self.add_vuln('Host Header Injection', 'HIGH', 'Host in Location header', ...)
```

---

## 4. Parametre Fuzzing — Gereksiz istek ve r1 konumu

**Sorun:** Her parametre için `r1 = self.request(base)` tekrarlanıyor; aynı base için 30 kez aynı istek atılıyor.

**Öneri:** `r1`’i parametre döngüsünün dışına al:

```python
for url in list(self.crawled_urls)[:10]:
    parsed = urlparse(url)
    if '?' in url:
        continue
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    r1 = self.request(base)   # Bir kez
    if not r1:
        continue
    for pname in common_params[:30]:
        r2 = self.request(base, params={pname: 'FUZZTEST_12345'})
        ...
```

---

## 5. Directory Brute-Force — Çok fazla zafiyet kaydı

**Sorun:** Her bulunan yol için bir “Sensitive Files” zafiyeti ekleniyor; 50+ yol bulunursa rapor şişer.

**Öneri:** Ya üst sınır koyun ya da tek özet zafiyet + detayı “info”/liste olarak tutun:

```python
# Örnek: En fazla 15 veya sadece HIGH severity
for url, status, sev, word in sorted(found, key=lambda x: (-x[2]=='HIGH', x[2]))[:15]:
    self.add_vuln(...)
# Veya tek "Discovery" + listede detay
if found:
    self.add_info('Directory brute', f"{len(found)} yol: " + ", ".join(w for _,_,_,w in found[:25]))
    for ... in found[:15]:
        self.add_vuln(...)
```

---

## 6. GraphQL — Introspection query string

**Sorun:** GET isteğinde `params={'query': '{ __schema { types { name } } }'}` kullanılıyor; boşluklar URL’de sorun çıkarabilir.

**Öneri:** GET için query’yi `quote()` ile encode edin veya sadece POST kullanın.

---

## 7. Kullanılmayan sabit

**Sorun:** `SENSITIVE_PATHS` tanımlı ama artık sadece `DIRLIST` / `scan_directories` kullanılıyor.

**Öneri:** Ya kaldırın ya da `scan_directories` içinde ek bir “hassas yol” listesi olarak kullanın (kısa, hedefli kontrol).

---

## 8. Rate limit uygulaması

**Öneri:** `self._req_count % 10 == 0` yerine her N. istekte değil, her istekten sonra kısa sleep (örn. `time.sleep(self.rate_limit)`) daha öngörülebilir olur; agresif taramada WAF’a daha az takılır.

---

## Özet

| Konu                    | Önem  | Öneri                          |
|-------------------------|-------|---------------------------------|
| SSTI tuple/expected     | Orta  | 3’lü tuple + güvenli unpack     |
| IDOR urlencode          | Yüksek| `urlencode` ile test_url       |
| Host Header duplicate   | Orta  | Tek rapor + Location kontrolü  |
| Param fuzz r1           | Orta  | r1’i döngü dışına al           |
| Dir brute sayısı        | Düşük | Cap veya özet + detay          |
| SENSITIVE_PATHS         | Düşük | Kaldır veya kullan             |
| Rate limit              | Düşük | İsteğe göre her istekte sleep  |

Bu düzeltmeleri uyguladıktan sonra kod production için daha hazır olur.
