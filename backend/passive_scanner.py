"""
backend/passive_scanner.py
Pasif web güvenlik tarayıcısı.
Kaynak: Untitled.ipynb — Gradio kısmı çıkarıldı, FastAPI'ye entegre edildi.
"""

import time
import math
import socket
import ssl
import json
from dataclasses import dataclass, asdict
from collections import deque, Counter
from urllib.parse import urlparse, urljoin, urldefrag
from html.parser import HTMLParser
from typing import Dict, List, Set

import requests

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_url(u: str) -> str:
    u, _ = urldefrag(u)
    return u.strip()


def is_http_url(u: str) -> bool:
    return urlparse(u).scheme.lower() in ("http", "https")


def same_host(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.hostname or "").lower() == (pb.hostname or "").lower()


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: List[str] = []
        self.assets: List[str] = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag in ("a", "link"):
            href = attr.get("href")
            if href:
                self.links.append(href)
                self.assets.append(href)
        if tag in ("script", "img", "iframe", "source"):
            src = attr.get("src")
            if src:
                self.assets.append(src)


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    id: str
    severity: str
    title: str
    url: str
    evidence: Dict[str, str]
    recommendation: str


def add_finding(findings: List[Finding], **kw):
    findings.append(Finding(**kw))


# ---------------------------------------------------------------------------
# Severity config
# ---------------------------------------------------------------------------

SEV_TR = {"HIGH": "Yüksek", "MEDIUM": "Orta", "LOW": "Düşük", "INFO": "Bilgi"}
SEV_WEIGHT = {"HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 1}

SEC_HEADERS = {
    "strict-transport-security":  ("HSTS eksik", "Strict-Transport-Security ekleyin (includeSubDomains; uygunsa preload)."),
    "content-security-policy":    ("CSP eksik", "Content-Security-Policy tanımlayın."),
    "x-frame-options":            ("Clickjacking koruması eksik", "X-Frame-Options veya CSP frame-ancestors kullanın."),
    "x-content-type-options":     ("nosniff eksik", "X-Content-Type-Options: nosniff ekleyin."),
    "referrer-policy":            ("Referrer-Policy eksik", "Referrer-Policy belirleyin."),
    "permissions-policy":         ("Permissions-Policy eksik", "Permissions-Policy belirleyin."),
}

# ---------------------------------------------------------------------------
# Check functions
# ---------------------------------------------------------------------------

def tls_inspect(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    out: dict = {}
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            out["tls_version"] = ssock.version() or ""
            cert = ssock.getpeercert()
            out["cert_notAfter"] = cert.get("notAfter", "")
            out["cert_subject"]  = str(cert.get("subject", []))
            out["cert_issuer"]   = str(cert.get("issuer", []))
    return out


def check_redirect_to_https(seed_url: str, session: requests.Session, findings: List[Finding]):
    p = urlparse(seed_url)
    http_url = p._replace(scheme="http").geturl()
    try:
        r = session.get(http_url, allow_redirects=True, timeout=10)
        if urlparse(r.url).scheme.lower() != "https":
            add_finding(
                findings,
                id="HTTPS-REDIRECT",
                severity="HIGH",
                title="HTTP → HTTPS yönlendirmesi yok",
                url=http_url,
                evidence={"son_url": r.url, "status_code": str(r.status_code)},
                recommendation="HTTP'yi HTTPS'e yönlendirin (301) ve HSTS uygulayın.",
            )
    except Exception as e:
        add_finding(
            findings,
            id="HTTP-CHECK-ERROR",
            severity="INFO",
            title="HTTP→HTTPS kontrolü doğrulanamadı",
            url=http_url,
            evidence={"hata": str(e)},
            recommendation="HTTP servisinin kapalı veya HTTPS'e zorlandığından emin olun.",
        )


def check_headers(url: str, resp: requests.Response, findings: List[Finding]):
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for h, (title, rec) in SEC_HEADERS.items():
        if h not in headers:
            add_finding(
                findings,
                id=f"HDR-{h.upper()}",
                severity="MEDIUM",
                title=title,
                url=url,
                evidence={"eksik_header": h},
                recommendation=rec,
            )

    sc = resp.headers.get("Set-Cookie")
    if sc:
        lines = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw, "headers") else [sc]
        for i, line in enumerate(lines, start=1):
            low = line.lower()
            miss = []
            if "secure"   not in low: miss.append("Secure")
            if "httponly" not in low: miss.append("HttpOnly")
            if "samesite" not in low: miss.append("SameSite")
            if miss:
                add_finding(
                    findings,
                    id=f"COOKIE-FLAGS-{i}",
                    severity="MEDIUM",
                    title="Çerez güvenlik bayrakları eksik",
                    url=url,
                    evidence={"set_cookie": line, "eksik_bayraklar": ", ".join(miss)},
                    recommendation="Secure/HttpOnly/SameSite bayraklarını etkinleştirin.",
                )


def check_mixed_content(page_url: str, assets: List[str], findings: List[Finding]):
    if urlparse(page_url).scheme.lower() != "https":
        return
    mixed = []
    for a in assets:
        full = urljoin(page_url, a)
        if is_http_url(full) and urlparse(full).scheme.lower() == "http":
            mixed.append(full)
    if mixed:
        add_finding(
            findings,
            id="MIXED-CONTENT",
            severity="MEDIUM",
            title="Mixed content (HTTPS sayfada HTTP kaynak)",
            url=page_url,
            evidence={"adet": str(len(mixed)), "ornekler": "; ".join(mixed[:10])},
            recommendation="Alt kaynakları HTTPS üzerinden yükleyin.",
        )


# ---------------------------------------------------------------------------
# Risk calculation
# ---------------------------------------------------------------------------

def compute_risk(findings: List[dict]) -> dict:
    sev_counts = Counter(str(f.get("severity", "INFO")).upper() for f in findings)
    points = sum(SEV_WEIGHT.get(sev, 1) * cnt for sev, cnt in sev_counts.items())
    risk = 100.0 * (1.0 - math.exp(-points / 25.0))
    risk = max(0.0, min(100.0, risk))
    total = sum(sev_counts.values()) or 1
    dist = {sev: 100.0 * sev_counts.get(sev, 0) / total for sev in ["HIGH", "MEDIUM", "LOW", "INFO"]}
    return {
        "sev_counts": dict(sev_counts),
        "weighted_points": points,
        "risk_percent": risk,
        "distribution_percent": dist,
    }


# ---------------------------------------------------------------------------
# Main scan function
# ---------------------------------------------------------------------------

def crawl_and_scan(
    seed_url: str,
    max_pages: int = 30,
    delay: float = 0.25,
    timeout: float = 10.0,
) -> dict:
    session = requests.Session()
    session.headers.update({"User-Agent": "SafeWebBaselineScanner/2.0 (Passive)"})

    findings: List[Finding] = []
    visited: Set[str] = set()
    q: deque = deque([normalize_url(seed_url)])
    errors = []

    check_redirect_to_https(seed_url, session, findings)

    host = urlparse(seed_url).hostname
    if host and urlparse(seed_url).scheme.lower() == "https":
        try:
            tls = tls_inspect(host, 443, timeout=5.0)
        except Exception as e:
            tls = {"hata": str(e)}
        add_finding(
            findings,
            id="TLS-INFO",
            severity="INFO",
            title="TLS uç nokta bilgisi",
            url=seed_url,
            evidence=tls,
            recommendation="Modern TLS sürümleri ve geçerli sertifika yönetimi sağlayın.",
        )

    pages_scanned = 0
    while q and pages_scanned < max_pages:
        url = normalize_url(q.popleft())
        if url in visited or not is_http_url(url) or not same_host(seed_url, url):
            continue
        visited.add(url)
        try:
            resp = session.get(url, allow_redirects=True, timeout=timeout)
            pages_scanned += 1
            check_headers(url, resp, findings)
            ctype = (resp.headers.get("Content-Type", "") or "").lower()
            if "text/html" in ctype:
                parser = LinkExtractor()
                try:
                    parser.feed(resp.text or "")
                except Exception:
                    parser.links, parser.assets = [], []
                check_mixed_content(url, parser.assets, findings)
                for raw in parser.links:
                    nxt = normalize_url(urljoin(url, raw))
                    if nxt not in visited and same_host(seed_url, nxt):
                        q.append(nxt)
            time.sleep(max(delay, 0.0))
        except Exception as e:
            errors.append({"url": url, "error": str(e)})

    report = {
        "scanned_at": now_iso(),
        "seed_url": seed_url,
        "pages_scanned": pages_scanned,
        "unique_urls_seen": len(visited),
        "errors": errors,
        "findings": [asdict(f) for f in findings],
    }
    report["risk"] = compute_risk(report["findings"])
    return report


# ---------------------------------------------------------------------------
# Dashboard HTML renderer (notebook'tan uyarlandı)
# ---------------------------------------------------------------------------

def render_dashboard_html(report: dict) -> str:
    def esc(s: str) -> str:
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    risk = report.get("risk", {}) or {}
    dist = risk.get("distribution_percent", {}) or {}
    sev_counts = risk.get("sev_counts", {}) or {}
    rp = float(risk.get("risk_percent", 0.0))

    high = float(dist.get("HIGH", 0.0))
    med  = float(dist.get("MEDIUM", 0.0))
    low  = float(dist.get("LOW", 0.0))
    info = float(dist.get("INFO", 0.0))
    stop1 = high
    stop2 = high + med
    stop3 = high + med + low

    findings = report.get("findings", []) or []
    grouped: dict = {"HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        grouped.get(sev, grouped["INFO"]).append(f)

    def badge(sev: str) -> str:
        cls = {"HIGH": "sev-high", "MEDIUM": "sev-med", "LOW": "sev-low", "INFO": "sev-info"}.get(sev, "sev-info")
        return f'<span class="badge {cls}">{SEV_TR.get(sev, sev)}</span>'

    cards = []
    for sev in ["HIGH", "MEDIUM", "LOW", "INFO"]:
        if not grouped[sev]:
            continue
        cards.append(f"<h2 style='margin:18px 0 8px;color:#a9b7c7;'>{SEV_TR[sev]} Bulgular ({len(grouped[sev])})</h2>")
        for f in grouped[sev]:
            ev = f.get("evidence", {}) or {}
            ev_html = ""
            if isinstance(ev, dict) and ev:
                ev_items = "".join(
                    f"<li><b>{esc(str(k))}:</b> {esc(str(v))}</li>" for k, v in ev.items()
                )
                ev_html = f"<ul class='evidence'>{ev_items}</ul>"
            cards.append(f"""
            <div class="pcard">
              <div class="card-head">
                {badge(sev)}
                <div class="ptitle">{esc(str(f.get('title', '')))} <span class="fid">({esc(str(f.get('id', '')))})</span></div>
              </div>
              <div class="pmeta"><b>URL:</b> {esc(str(f.get('url', '')))}</div>
              {ev_html}
              <div class="rec"><b>Öneri:</b> {esc(str(f.get('recommendation', '')))}</div>
            </div>""")

    safe_note = ""
    if not findings or all(str(f.get("severity", "INFO")).upper() == "INFO" for f in findings):
        safe_note = """
        <div style="padding:14px 18px;border-radius:14px;background:rgba(0,242,138,0.08);
             border:1px solid rgba(0,242,138,0.28);color:#bfffe8;margin-top:14px;">
          <div style="font-weight:800;color:#00f28a;font-size:16px;">✅ Kritik/Yüksek/Orta seviye açık bulunamadı</div>
          <div style="margin-top:4px;color:#a9b7c7;font-size:13px;">
            Bu sonuç pasif kontrollere (header, TLS, çerez, HTTP→HTTPS) dayanır.
            Aktif exploit denemesi yapılmadı.
          </div>
        </div>"""

    return f"""
<div style="background:#0b0f14;padding:18px;border-radius:16px;border:1px solid #1f2a37;color:#e7eef7;font-family:Inter,Arial,sans-serif;">
  <div style="color:#a9b7c7;font-size:13px;">
    Başlangıç URL: <strong style="color:#8fd3ff;">{esc(str(report.get("seed_url", "")))}</strong>
    &nbsp;|&nbsp; Tarama (UTC): {esc(str(report.get("scanned_at", "")))}
  </div>

  <div style="display:grid;grid-template-columns:1.2fr 0.8fr;gap:16px;margin-top:14px;">
    <div style="background:#121a24;border:1px solid #1f2a37;border-radius:16px;padding:16px;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;">
        <div>
          <div style="color:#a9b7c7;font-size:13px;">Genel Risk Skoru</div>
          <div style="font-size:44px;font-weight:800;color:{'#ff5d5d' if rp > 50 else '#ffb020' if rp > 20 else '#00f28a'};">%{rp:.1f}</div>
          <div style="color:#a9b7c7;font-size:13px;">Ağırlıklı puan: {esc(str(risk.get("weighted_points", 0)))}</div>
        </div>
        <div style="display:flex;align-items:center;gap:16px;">
          <div class="donut-ps"></div>
          <div style="font-size:14px;line-height:1.8;">
            <div><span class="badge sev-high">Yüksek</span> %{high:.1f} &nbsp;({sev_counts.get("HIGH", 0)} adet)</div>
            <div><span class="badge sev-med">Orta</span> %{med:.1f} &nbsp;({sev_counts.get("MEDIUM", 0)} adet)</div>
            <div><span class="badge sev-low">Düşük</span> %{low:.1f} &nbsp;({sev_counts.get("LOW", 0)} adet)</div>
            <div><span class="badge sev-info">Bilgi</span> %{info:.1f} &nbsp;({sev_counts.get("INFO", 0)} adet)</div>
          </div>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px;">
        <div style="background:rgba(255,255,255,0.02);border-radius:10px;padding:10px;">
          <div style="color:#a9b7c7;font-size:12px;">Taranan sayfa</div>
          <div style="font-size:22px;font-weight:800;">{esc(str(report.get("pages_scanned", 0)))}</div>
        </div>
        <div style="background:rgba(255,255,255,0.02);border-radius:10px;padding:10px;">
          <div style="color:#a9b7c7;font-size:12px;">Benzersiz URL</div>
          <div style="font-size:22px;font-weight:800;">{esc(str(report.get("unique_urls_seen", 0)))}</div>
        </div>
      </div>

      <div style="margin-top:14px;">
        <div style="color:#a9b7c7;font-size:12px;margin-bottom:6px;">Dağılım</div>
        {''.join([
            f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">'
            f'<div style="width:54px;font-size:12px;color:#a9b7c7;">{label}</div>'
            f'<div style="flex:1;height:10px;border-radius:999px;background:#0b0f14;border:1px solid #1f2a37;overflow:hidden;">'
            f'<span style="display:block;height:100%;width:{pct:.2f}%;background:{col};border-radius:999px;"></span></div>'
            f'<div style="width:18px;text-align:right;font-size:12px;font-weight:700;">{cnt}</div></div>'
            for label, pct, col, cnt in [
                ("Yüksek", high, "#ff5d5d", sev_counts.get("HIGH", 0)),
                ("Orta",   med,  "#ffb020", sev_counts.get("MEDIUM", 0)),
                ("Düşük",  low,  "#4aa3ff", sev_counts.get("LOW", 0)),
                ("Bilgi",  info, "#7a8aa0", sev_counts.get("INFO", 0)),
            ] if pct > 0
        ])}
      </div>
    </div>

    <div style="background:#121a24;border:1px solid #1f2a37;border-radius:16px;padding:16px;">
      <div style="color:#a9b7c7;font-size:13px;font-weight:700;margin-bottom:8px;">Tarama Hakkında</div>
      <p style="color:#c8d8e8;font-size:13px;line-height:1.55;margin:0 0 12px;">
        Bu tarama <b>pasif</b> kontroller yapar:<br>
        TLS/HTTPS durumu, güvenlik başlıkları, çerez bayrakları, mixed content, HTTP→HTTPS yönlendirme.
        Aktif istismar veya payload denemesi <b>içermez</b>.
      </p>
      <div style="color:#a9b7c7;font-size:12px;">Hata</div>
      <div style="font-size:14px;">{len(report.get("errors", []))} adet</div>
    </div>
  </div>

  {safe_note}

  <div style="margin-top:4px;">{''.join(cards)}</div>
</div>

<style>
  .badge {{padding:4px 10px;border-radius:999px;font-weight:700;font-size:12px;}}
  .sev-high {{background:#ff5d5d;color:#2b0b0b;}}
  .sev-med  {{background:#ffb020;color:#2b1b00;}}
  .sev-low  {{background:#4aa3ff;color:#021018;}}
  .sev-info {{background:#7a8aa0;color:#021018;}}
  .pcard {{background:#121a24;border:1px solid #1f2a37;border-radius:14px;padding:14px;margin:8px 0;}}
  .card-head {{display:flex;align-items:center;gap:10px;flex-wrap:wrap;}}
  .ptitle {{font-size:15px;font-weight:800;flex:1;}}
  .fid {{color:#a9b7c7;font-weight:700;font-size:12px;}}
  .pmeta {{margin-top:8px;color:#cfe0f2;font-size:13px;}}
  .evidence {{margin:8px 0 0 18px;color:#c2d2e6;font-size:13px;}}
  .rec {{margin-top:10px;padding:8px 10px;background:rgba(255,255,255,0.03);border-radius:8px;
         color:#b2d0ee;font-size:13px;border-left:3px solid rgba(143,211,255,0.25);}}
  .donut-ps {{
    width:140px;height:140px;border-radius:50%;position:relative;flex-shrink:0;
    background:conic-gradient(
      #ff5d5d 0% {stop1:.2f}%,
      #ffb020 {stop1:.2f}% {stop2:.2f}%,
      #4aa3ff {stop2:.2f}% {stop3:.2f}%,
      #7a8aa0 {stop3:.2f}% 100%
    );
  }}
  .donut-ps:after {{
    content:"";position:absolute;inset:22px;
    background:#121a24;border-radius:50%;border:1px solid #1f2a37;
  }}
</style>
"""
