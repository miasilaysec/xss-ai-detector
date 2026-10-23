#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Improved Web Security Scanner (safe defaults)
- Passive checks + optional active/intrusive tests (disabled by default)
- Better parser, cookie parsing, retries, logging, secret masking

Use responsibly (only against systems you own/have permission).
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import re
import socket
import ssl
import sys
import time
from collections import deque, Counter
from dataclasses import dataclass, asdict, field
from html.parser import HTMLParser
from http import cookies as http_cookies
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urldefrag, urlencode, parse_qs

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException
from urllib3.util.retry import Retry
import threading

# --- Config (set in main/crawl) ---
CONFIG: Dict[str, object] = {
    "active": False,
    "intrusive": False,
    "keep_secrets": False,  # if True, do not mask secrets in reports
}

# Basic setup
SCANNER_UA = "Mozilla/5.0 (compatible; SecurityScanner/2.0; +own-server-test)"
logger = logging.getLogger("scanner")

# Minimal payloads / patterns (kept small)
SQLI_PAYLOADS = ["'", "' OR '1'='1", "' AND 1=2--"]
SQLI_ERRORS = ["sql syntax", "syntax error", "you have an error in your sql", "sqlite_"]
XSS_PAYLOADS = ['"><script>alert(1)</script>', '<img src=x onerror=alert(1)>']
XSS_REFLECTIONS = ["alert(1)", "onerror=alert(1)", "onload=alert(1)"]
REDIRECT_PAYLOADS = ["https://evil.example"]

SENSITIVE_PATTERNS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "private_key": r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",
    "email": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
}

COMMON_PATHS = ["/.git/HEAD", "/.env", "/backup.zip", "/swagger.json", "/admin", "/phpmyadmin"]

SEC_HEADERS = {
    "strict-transport-security": ("HIGH", "HSTS eksik", "Strict-Transport-Security ekleyin"),
    "content-security-policy": ("HIGH", "CSP eksik", "Content-Security-Policy tanımlayın"),
}

SEV_WEIGHT = {"HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 1}


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def normalize_url(u: str) -> str:
    u, _ = urldefrag(u)
    p = urlparse(u)
    scheme = p.scheme.lower() or "http"
    netloc = (p.hostname or "").lower()
    if p.port:
        netloc = f"{netloc}:{p.port}"
    path = p.path or "/"
    return f"{scheme}://{netloc}{path.rstrip('/') or '/'}{('?' + p.query) if p.query else ''}"


def is_http_url(u: str) -> bool:
    return urlparse(u).scheme.lower() in ("http", "https")


def safe_filename(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.\-]+", "_", s)[:120]


def mask_secret(s: str) -> str:
    """Hassas içeriği raporda tam göstermez; kısa önek + uzunluk bilgisi verir."""
    if CONFIG.get("keep_secrets"):
        return s
    s = str(s)
    if not s:
        return ""
    n = len(s)
    if n <= 4:
        return "•" * n
    return f"{s[:4]}… ({n} karakter)"


@dataclass
class ScanContext:
    """Tarama başına bulgu deduplikasyonu (paralel taramalar birbirini etkilemez)."""
    dedup_ids: Set[str] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    url: str
    evidence: Dict[str, str]
    recommendation: str
    cvss_hint: str = ""


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []
        self.assets: List[str] = []
        self.forms: List[Dict] = []
        self._current_form: Optional[Dict] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attrd = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "link"):
            href = attrd.get("href")
            if href:
                self.links.append(href)
        if tag in ("script", "img", "iframe", "source", "video", "audio"):
            src = attrd.get("src")
            if src:
                self.assets.append(src)
        if tag == "form":
            form = {"action": attrd.get("action", ""), "method": (attrd.get("method", "get") or "get").upper(), "inputs": []}
            self.forms.append(form)
            self._current_form = form
        if tag in ("input", "textarea", "select") and self._current_form is not None:
            # store all attributes of the input for later checks
            self._current_form["inputs"].append(attrd)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


def add_finding(findings: List[Finding], ctx: ScanContext, dedup_key: str = "", **kwargs) -> None:
    key = dedup_key or f"{kwargs.get('id','')}:{kwargs.get('url','')}:{kwargs.get('title','')}"
    with ctx.lock:
        if key in ctx.dedup_ids:
            return
        ctx.dedup_ids.add(key)
    findings.append(Finding(**kwargs))


# --- helpers: requests session with retries ---
def configure_session(session: requests.Session, retries: int = 3, backoff: float = 0.5) -> None:
    retry = Retry(total=retries, backoff_factor=backoff, status_forcelist=[429, 500, 502, 503, 504], allowed_methods=["GET", "POST"])
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": SCANNER_UA})


# --- passive checks (examples) ---
def check_security_headers(url: str, resp: requests.Response, findings: List[Finding], ctx: ScanContext) -> None:
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for h, (sev, title, rec) in SEC_HEADERS.items():
        if h not in headers:
            add_finding(findings,
                        ctx,
                        id=f"HDR-{h.upper().replace('-','_')}",
                        severity=sev,
                        category="Security Headers",
                        title=title,
                        url=url,
                        evidence={"missing": h},
                        recommendation=rec)


def parse_set_cookie_lines(resp: requests.Response) -> List[str]:
    # Prefer raw.headers if available, otherwise fall back to header string split
    lines: List[str] = []
    try:
        raw = getattr(resp, "raw", None)
        if raw is not None and getattr(raw, "headers", None) is not None:
            # some transports expose get_all / getlist
            hdrs = getattr(raw.headers, "get_all", None) or getattr(raw.headers, "getlist", None)
            if hdrs:
                lines = hdrs("Set-Cookie") or []
    except Exception:
        pass

    if not lines:
        v = resp.headers.get("Set-Cookie")
        if v:
            # Best-effort split (may not be perfect for commas in values)
            lines = [line.strip() for line in re.split(r'\r?\n|,(?=[^ ;]+=)', v) if line.strip()]
    return lines


def check_cookies(url: str, resp: requests.Response, findings: List[Finding], ctx: ScanContext) -> None:
    set_cookies = parse_set_cookie_lines(resp)
    for i, line in enumerate(set_cookies, 1):
        # try to parse cookie name/value
        try:
            sc = http_cookies.SimpleCookie()
            sc.load(line)
            for name, morsel in sc.items():
                val = morsel.value or ""
                low = line.lower()
                missing = []
                if "secure" not in low:
                    missing.append("Secure")
                if "httponly" not in low:
                    missing.append("HttpOnly")
                if "samesite" not in low:
                    missing.append("SameSite")
                ev = {"cookie_name": name}
                if val:
                    ev["cookie_value"] = mask_secret(val)
                    if len(val) < 20:
                        add_finding(findings,
                                    ctx,
                                    dedup_key=f"COOKIE-SHORT:{url}:{name}",
                                    id="COOKIE-WEAK",
                                    severity="MEDIUM",
                                    category="Authentication",
                                    title="Kısa/güçsüz görünen oturum çerezi",
                                    url=url,
                                    evidence=ev,
                                    recommendation="Session token'ları yeterli uzunlukta ve entropiyle üretilmelidir.")
                if missing:
                    ev["missing_flags"] = ", ".join(missing)
                    add_finding(findings,
                                ctx,
                                dedup_key=f"COOKIE-FLAGS:{url}:{name}:{','.join(missing)}",
                                id="COOKIE-FLAGS",
                                severity="MEDIUM",
                                category="Cookie Security",
                                title=f"Çerez güvenlik bayrakları eksik: {name}",
                                url=url,
                                evidence=ev,
                                recommendation="Tüm çerezlere Secure, HttpOnly ve SameSite ekleyin.")
        except Exception:
            # fallback: best-effort name extraction
            name = line.split("=", 1)[0].strip() if "=" in line else f"cookie-{i}"
            add_finding(findings,
                        ctx,
                        dedup_key=f"COOKIE-PARSE-FAIL:{url}:{name}",
                        id="COOKIE-PARSE-FAIL",
                        severity="INFO",
                        category="Cookie",
                        title="Set-Cookie parse edilemedi",
                        url=url,
                        evidence={"raw": mask_secret(line[:200])},
                        recommendation="Set-Cookie header'larını inceleyin.")


def check_sensitive_exposure(page_url: str, body: str, findings: List[Finding], ctx: ScanContext) -> None:
    for pname, pattern in SENSITIVE_PATTERNS.items():
        for m in re.finditer(pattern, body):
            sample = m.group(0)
            add_finding(findings,
                        ctx,
                        dedup_key=f"SENSITIVE:{page_url}:{pname}:{sample[:20]}",
                        id=f"SENSITIVE-{pname.upper()}",
                        severity="HIGH" if pname in ("private_key",) else "MEDIUM",
                        category="Sensitive Data",
                        title=f"Hassas veri ifşası: {pname}",
                        url=page_url,
                        evidence={"sample": mask_secret(sample)},
                        recommendation=f"{pname} türü hassas içeriği response'dan kaldırın.")


# --- Active tests (disabled unless CONFIG['active']) ---
def test_sqli_in_params(url: str, session: requests.Session, findings: List[Finding], ctx: ScanContext) -> None:
    if not CONFIG.get("active"):
        return
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return
    for p in params:
        orig = {k: v[0] for k, v in params.items()}
        for payload in SQLI_PAYLOADS:
            test = dict(orig)
            test[p] = payload
            turl = parsed._replace(query=urlencode(test)).geturl()
            try:
                r = session.get(turl, timeout=6, allow_redirects=False)
                body = (r.text or "").lower()
                if any(err in body for err in SQLI_ERRORS):
                    add_finding(findings,
                                ctx,
                                dedup_key=f"SQLI:{url}:{p}",
                                id="SQLI-ERROR",
                                severity="HIGH",
                                category="SQLi",
                                title=f"SQL Injection (error-based): {p}",
                                url=url,
                                evidence={"payload": mask_secret(payload)},
                                recommendation="Prepared statements/kütüphaneler kullanın.")
                    return
            except RequestException:
                pass


def test_xss_in_params(url: str, session: requests.Session, findings: List[Finding], ctx: ScanContext) -> None:
    if not CONFIG.get("active"):
        return
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return
    for p in params:
        orig = {k: v[0] for k, v in params.items()}
        for payload in XSS_PAYLOADS:
            test = dict(orig)
            test[p] = payload
            turl = parsed._replace(query=urlencode(test)).geturl()
            try:
                r = session.get(turl, timeout=6, allow_redirects=False)
                body = (r.text or "").lower()
                if any(ref.lower() in body for ref in XSS_REFLECTIONS):
                    add_finding(findings,
                                ctx,
                                dedup_key=f"XSS:{url}:{p}",
                                id="XSS-REFLECTED",
                                severity="HIGH",
                                category="XSS",
                                title=f"Reflected XSS: {p}",
                                url=url,
                                evidence={"payload": mask_secret(payload)},
                                recommendation="Girdi validasyonu ve output encoding uygulayın.")
                    return
            except RequestException:
                pass


def test_open_redirect(url: str, session: requests.Session, findings: List[Finding], ctx: ScanContext) -> None:
    if not CONFIG.get("active"):
        return
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    for p, vals in params.items():
        if any(k in p.lower() for k in ("url", "redirect", "next", "return")):
            test = {k: v[0] for k, v in params.items()}
            test[p] = REDIRECT_PAYLOADS[0]
            turl = parsed._replace(query=urlencode(test)).geturl()
            try:
                r = session.get(turl, timeout=6, allow_redirects=False)
                loc = r.headers.get("Location", "")
                if loc and "evil.example" in loc:
                    add_finding(findings,
                                ctx,
                                dedup_key=f"REDIRECT:{url}:{p}",
                                id="OPEN-REDIRECT",
                                severity="MEDIUM",
                                category="Open Redirect",
                                title=f"Open redirect: {p}",
                                url=url,
                                evidence={"location": loc},
                                recommendation="Yönlendirme hedeflerini whitelistleyin.")
                    return
            except RequestException:
                pass


# --- Path scanning (limited) ---
def scan_common_paths(base_url: str, session: requests.Session, findings: List[Finding], ctx: ScanContext) -> None:
    base = base_url.rstrip("/")
    interesting = {200, 401, 403, 500}
    found = []
    for p in COMMON_PATHS:
        try:
            r = session.get(base + p, timeout=6, allow_redirects=False)
            if r.status_code in interesting:
                found.append((p, r.status_code))
                if p == "/.env" and r.status_code == 200:
                    add_finding(findings,
                                ctx,
                                id="ENV-EXPOSED",
                                severity="HIGH",
                                category="Info Leak",
                                title=".env accessible",
                                url=base + p,
                                evidence={"preview": mask_secret((r.text or "")[:200])},
                                recommendation=".env dosyasını erişime kapatın.")
        except RequestException:
            pass
    if found:
        add_finding(findings,
                    ctx,
                    id="PATH-SCAN",
                    severity="INFO",
                    category="Path Scan",
                    title=f"{len(found)} interesting paths",
                    url=base_url,
                    evidence={"paths": ", ".join(f"{p}({s})" for p, s in found[:10])},
                    recommendation="Gereksiz endpointleri kapatın.")


# --- Risk compute & renderers (kept simple) ---
def compute_risk(findings: List[Dict]) -> Dict:
    sev_counts = Counter(str(f.get("severity", "INFO")).upper() for f in findings)
    total = sum(sev_counts.values()) or 1
    weighted = sum(SEV_WEIGHT.get(s, 1) * c for s, c in sev_counts.items())
    risk = 100.0 * (1.0 - math.exp(-weighted / 30.0))
    risk = max(0.0, min(100.0, risk))
    dist = {s: 100.0 * sev_counts.get(s, 0) / total for s in ["HIGH", "MEDIUM", "LOW", "INFO"]}
    return {"sev_counts": dict(sev_counts), "weighted_points": weighted, "risk_percent": risk, "distribution_percent": dist}


def render_markdown(report: Dict) -> str:
    lines = [f"# Web Security Report for {report.get('seed_url')}", ""]
    lines.append(f"- Scanned at: {report.get('scanned_at')}")
    lines.append(f"- Pages: {report.get('pages_scanned')}")
    lines.append(f"- Findings: {len(report.get('findings', []))}")
    lines.append("")
    for f in report.get("findings", []):
        lines.append(f"## [{f.get('severity')}] {f.get('title')} ({f.get('id')})")
        lines.append(f"- URL: {f.get('url')}")
        ev = f.get("evidence", {})
        for k, v in ev.items():
            lines.append(f"  - {k}: {v}")
        lines.append(f"- Recommendation: {f.get('recommendation')}")
        lines.append("")
    return "\n".join(lines)


# --- Crawler + Orchestrator ---
def crawl_and_scan(seed_url: str, max_pages: int, delay: float, timeout: float, concurrency: int = 1) -> Dict:
    ctx = ScanContext()
    findings: List[Finding] = []
    visited: Set[str] = set()
    queue: deque = deque()
    errors: List[Dict] = []
    queue_lock = threading.Lock()

    seed_url = normalize_url(seed_url)
    queue.append(seed_url)

    # global light checks (single-threaded)
    check_tls(seed_url, findings, ctx)
    # use a temporary session for path scanning
    tmp_sess = requests.Session()
    configure_session(tmp_sess)
    scan_common_paths(seed_url, tmp_sess, findings, ctx)
    tmp_sess.close()

    pages_scanned = [0]  # mutable counter for threads

    def worker() -> None:
        sess = requests.Session()
        configure_session(sess)
        try:
            while True:
                with queue_lock:
                    if pages_scanned[0] >= max_pages:
                        break
                    # find next URL
                    nxt_url = None
                    while queue and nxt_url is None:
                        candidate = normalize_url(queue.popleft())
                        if candidate in visited or not is_http_url(candidate):
                            continue
                        nxt_url = candidate
                    if nxt_url is None:
                        break
                    visited.add(nxt_url)
                    pages_scanned[0] += 1
                url = nxt_url
                try:
                    resp = sess.get(url, allow_redirects=True, timeout=timeout)
                    logger.info("[%d/%d] %s %s", pages_scanned[0], max_pages, resp.status_code, url)

                    check_security_headers(url, resp, findings, ctx)
                    check_cookies(url, resp, findings, ctx)

                    ctype = resp.headers.get("Content-Type", "").lower()
                    body = resp.text or ""
                    if "text/html" in ctype:
                        check_sensitive_exposure(url, body, findings, ctx)
                        parser = PageParser()
                        try:
                            parser.feed(body)
                        except Exception:
                            pass

                        # active tests (only if enabled)
                        test_sqli_in_params(url, sess, findings, ctx)
                        test_xss_in_params(url, sess, findings, ctx)
                        test_open_redirect(url, sess, findings, ctx)

                        # enqueue discovered links
                        with queue_lock:
                            for raw in parser.links:
                                nxt = normalize_url(urljoin(url, raw))
                                if nxt not in visited and is_http_url(nxt):
                                    queue.append(nxt)

                    time.sleep(max(delay, 0.0))
                except Exception as e:
                    with queue_lock:
                        errors.append({"url": url, "error": str(e)})
        finally:
            try:
                sess.close()
            except Exception:
                pass

    # start worker threads
    threads = []
    for _ in range(max(1, int(concurrency))):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads.append(t)

    # wait for threads to finish
    for t in threads:
        t.join()

    summary = {
        "scanned_at": now_iso(),
        "seed_url": seed_url,
        "pages_scanned": pages_scanned[0],
        "unique_urls_seen": len(visited),
        "errors": errors,
        "findings": [asdict(f) for f in findings],
    }
    summary["risk"] = compute_risk(summary["findings"])
    return summary


# TLS check re-used (copied/adapted)
def check_tls(seed_url: str, findings: List[Finding], ctx: ScanContext) -> None:
    p = urlparse(seed_url)
    if p.scheme.lower() != "https":
        add_finding(findings,
                    ctx,
                    id="NO-HTTPS",
                    severity="HIGH",
                    category="Transport",
                    title="Site HTTPS kullanmıyor",
                    url=seed_url,
                    evidence={"scheme": p.scheme},
                    recommendation="HTTPS kullanın.")
        return
    host = p.hostname
    port = p.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version() or ""
                if version and version.startswith("TLSv1"):
                    add_finding(findings,
                                ctx,
                                id="TLS-OLD",
                                severity="HIGH",
                                category="Transport",
                                title=f"Eski TLS: {version}",
                                url=seed_url,
                                evidence={"version": version},
                                recommendation="TLS 1.2/1.3 kullanın.")
    except Exception as e:
        add_finding(findings,
                    ctx,
                    id="TLS-ERR",
                    severity="INFO",
                    category="Transport",
                    title="TLS kontrolü başarısız",
                    url=seed_url,
                    evidence={"error": str(e)},
                    recommendation="Manuel kontrol yapın.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Improved Web Security Scanner (use responsibly)")
    ap.add_argument("url", help="Target URL (https://...)")
    ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--delay", type=float, default=0.25)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--concurrency", type=int, default=1, help="Number of worker threads for crawling")
    ap.add_argument("--out", default=None)
    ap.add_argument("--active", action="store_true", help="Enable non-intrusive active tests (SQLi/XSS probes)")
    ap.add_argument("--intrusive", action="store_true", help="Enable intrusive tests (DANGEROUS)")
    ap.add_argument("--keep-secrets", action="store_true", help="Do not mask secrets in reports (use carefully)")
    ap.add_argument("--verbose", action="store_true", help="Verbose logging")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s: %(message)s")
    CONFIG["active"] = args.active
    CONFIG["intrusive"] = args.intrusive
    CONFIG["keep_secrets"] = args.keep_secrets

    seed = args.url.strip()
    if not is_http_url(seed):
        print("HATA: Geçerli bir http/https URL girin.", file=sys.stderr)
        return 2

    prefix = args.out or safe_filename(urlparse(seed).hostname or "report")
    report = crawl_and_scan(seed, args.max_pages, args.delay, args.timeout, concurrency=args.concurrency)

    json_path = f"{prefix}_findings.json"
    md_path = f"{prefix}_rapor.md"
    html_path = f"{prefix}_rapor.html"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_markdown(report))
    # HTML renderer omitted for brevity; MD + JSON are primary outputs

    logger.info("Saved: %s, %s", json_path, md_path)
    logger.info("Findings: %d, Risk: %.1f%%", len(report.get("findings", [])), report.get("risk", {}).get("risk_percent", 0.0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
