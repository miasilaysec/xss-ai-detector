import csv
import os
import re
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, quote

XSS_PAYLOAD = "<script>alert(1)</script>"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
XSS_DATASET = os.path.join(BASE_DIR, "model", "XSS_dataset.csv")
_XSS_DATASET_CACHE = None

XSS_TYPES = {
    "script_tag": "Script Tag",
    "event_handler": "Event Handler",
    "js_uri": "JavaScript URI",
    "html_injection": "HTML Injection",
    "unknown": "Unknown",
}

XSS_TEXT_PATTERNS = {
    "script_tag": [
        r"<\s*script\b",
        r"</\s*script\s*>",
    ],
    "event_handler": [
        r"\bon\w+\s*=",
    ],
    "js_uri": [
        r"javascript\s*:",
        r"data\s*:\s*text\/html",
    ],
    "html_injection": [
        r"<\s*(img|svg|iframe|object|embed|link|style|meta|input|video|audio|textarea)\b[^>]*\b(on\w+\s*=|javascript:|data\s*:\s*text\/html)",
    ],
}

XSS_CODE_VULN_PATTERNS = [
    r"\$_get\s*\[.*?\]",
    r"\$_post\s*\[.*?\]",
    r"\$_request\s*\[.*?\]",
    r"\$_cookie\s*\[.*?\]",
    r"\$_server\s*\[.*?\]",
]

XSS_CODE_SAFE_PATTERNS = [
    r"htmlspecialchars\s*\(",
    r"htmlentities\s*\(",
    r"strip_tags\s*\(",
    r"filter_var\s*\(.*sanitize",
    r"\btextcontent\b",
    r"\binnertext\b",
    r"\bcreateTextNode\b",
    r"\bdompurify\.sanitize\b",
]

XSS_JS_DANGEROUS_SINKS = [
    r"\binnerhtml\b",
    r"\bouterhtml\b",
    r"\bdocument\.write\b",
    r"\bdocument\.writeln\b",
    r"\binsertadjacenthtml\b",
    r"\beval\s*\(",
    r"\bnew\s+Function\b",
    r"\bsettimeout\s*\(\s*['\"]",
    r"\bsetinterval\s*\(\s*['\"]",
]


def load_xss_dataset() -> tuple[list[str], list[str]]:
    global _XSS_DATASET_CACHE
    if _XSS_DATASET_CACHE is not None:
        return _XSS_DATASET_CACHE

    positives = []
    negatives = []
    if not os.path.isfile(XSS_DATASET):
        _XSS_DATASET_CACHE = (positives, negatives)
        return _XSS_DATASET_CACHE

    try:
        with open(XSS_DATASET, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                label = (row.get("Label") or "").strip()
                sentence = (row.get("Sentence") or "").strip()
                if not sentence:
                    continue
                if label == "1":
                    positives.append(sentence)
                else:
                    negatives.append(sentence)
    except Exception:
        pass

    _XSS_DATASET_CACHE = (positives, negatives)
    return _XSS_DATASET_CACHE


def _build_type_scores(detected_key: str | None, confidence: float) -> dict:
    base = {
        XSS_TYPES["script_tag"]: 0,
        XSS_TYPES["event_handler"]: 0,
        XSS_TYPES["js_uri"]: 0,
        XSS_TYPES["html_injection"]: 0,
    }
    if detected_key and detected_key in XSS_TYPES:
        label = XSS_TYPES[detected_key]
        base[label] = int(round(confidence * 100))
    return base


def analyze_xss_payload(payload: str) -> dict:
    text = (payload or "").strip()
    if not text:
        return {
            "xss_found": False,
            "confidence": 0.0,
            "risk": "Unknown",
            "matched_pattern": "empty_input",
            "xss_type": XSS_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
        }

    text_l = text.lower()
    evidence = []
    safe_reasons = []

    # Safe encoding detected -> downgrade unless explicit payload patterns exist
    safe_override = any(re.search(pat, text_l, re.IGNORECASE) for pat in XSS_CODE_SAFE_PATTERNS)
    if safe_override:
        safe_reasons.append("Output encoding veya safe DOM sink kullanılıyor")

    explicit_payload = re.search(r"<\s*script\b|on\w+\s*=|javascript\s*:", text_l, re.IGNORECASE)
    has_dangerous_sink = any(re.search(pat, text_l, re.IGNORECASE) for pat in XSS_JS_DANGEROUS_SINKS)

    if safe_override and not explicit_payload and not has_dangerous_sink:
        return {
            "xss_found": False,
            "confidence": 0.1,
            "risk": "Low Risk",
            "matched_pattern": "safe_encoding_detected",
            "xss_type": XSS_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
            "safe_reasons": safe_reasons,
            "evidence": [],
        }

    # Code-aware heuristics (PHP/templating snippets)
    if any(re.search(pat, text_l, re.IGNORECASE) for pat in XSS_CODE_VULN_PATTERNS):
        if not safe_override:
            return {
                "xss_found": True,
                "confidence": 0.85,
                "risk": "High Risk",
                "matched_pattern": "unsanitized_user_input",
                "xss_type": XSS_TYPES["html_injection"],
                "type_scores": _build_type_scores("html_injection", 0.85),
            }

    # JS-specific safe usage: script tag present but only safe sinks
    has_script_tag = re.search(r"<\s*script\b", text_l, re.IGNORECASE) is not None
    has_safe_sink = any(re.search(pat, text_l, re.IGNORECASE) for pat in XSS_CODE_SAFE_PATTERNS)
    if has_script_tag and has_safe_sink and not has_dangerous_sink:
        return {
            "xss_found": False,
            "confidence": 0.1,
            "risk": "Low Risk",
            "matched_pattern": "safe_dom_write",
            "xss_type": XSS_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
        }
    detected_key = None
    matched = None

    # Safe override short-circuit when no explicit payload exists
    if safe_override and not re.search(r"<\s*script\b|on\w+\s*=|javascript\s*:", text_l, re.IGNORECASE):
        return {
            "xss_found": False,
            "confidence": 0.1,
            "risk": "Low Risk",
            "matched_pattern": "safe_encoding_detected",
            "xss_type": XSS_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
            "safe_reasons": safe_reasons,
            "evidence": [],
        }

    # Dataset-based match (uses full dataset)
    try:
        positives, negatives = load_xss_dataset()
        for sample in positives:
            sample_norm = (sample or "").strip().lower()
            if sample_norm and sample_norm in text_l:
                detected_key = "event_handler"
                matched = f"dataset_pos:{sample_norm[:60]}"
                evidence.append("Dataset pozitif eşleşmesi bulundu")
                break
        if not detected_key:
            for sample in negatives:
                sample_norm = (sample or "").strip().lower()
                if sample_norm and sample_norm in text_l:
                    detected_key = None
                    matched = f"dataset_neg:{sample_norm[:60]}"
                    evidence.append("Dataset negatif eşleşmesi bulundu")
                    break
    except Exception:
        pass

    if not detected_key:
        for key, patterns in XSS_TEXT_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, text_l, re.IGNORECASE):
                    detected_key = key
                    matched = pat
                    evidence.append(f"Pattern eşleşmesi: {pat}")
                    break
            if detected_key:
                break

    if detected_key in {"script_tag", "event_handler", "js_uri"}:
        confidence = 0.9
        risk = "High Risk"
    elif detected_key == "html_injection":
        confidence = 0.7
        risk = "Medium Risk"
    else:
        confidence = 0.2
        risk = "Low Risk"

    if safe_override and detected_key is None:
        return {
            "xss_found": False,
            "confidence": 0.1,
            "risk": "Low Risk",
            "matched_pattern": "safe_encoding_detected",
            "xss_type": XSS_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
            "safe_reasons": safe_reasons,
            "evidence": [],
        }

    return {
        "xss_found": detected_key is not None,
        "confidence": confidence,
        "risk": risk,
        "matched_pattern": matched or "no_pattern",
        "xss_type": XSS_TYPES.get(detected_key or "unknown"),
        "type_scores": _build_type_scores(detected_key, confidence),
        "safe_reasons": safe_reasons,
        "evidence": evidence,
    }


# Parametre yoksa denenecek yaygın parametre adları (böylece parametresiz sayfalar da taranır)
_COMMON_PARAMS = ["q", "search", "query", "name", "keyword", "id", "term", "s"]


def inject_payload(url: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)

    if not qs:
        # Parametre yoksa yaygın bir parametre ile dene (sitenin arama/kutu alanları için)
        qs = {"q": [XSS_PAYLOAD]}

    # Tüm parametrelere payload ekle
    for key in qs:
        qs[key] = [XSS_PAYLOAD]

    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _test_one_url(test_url: str) -> bool:
    """Tek bir URL'de payload'ın yansıyıp yansımadığını kontrol eder."""
    try:
        r = requests.get(test_url, timeout=5)
        return XSS_PAYLOAD in r.text
    except Exception:
        return False


def active_xss_test(url: str) -> dict:
    try:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        tested_url = inject_payload(url)

        # Önce mevcut parametrelerle (veya ?q= ile) test et
        if _test_one_url(tested_url):
            return {
                "xss_found": True,
                "confidence": 0.9,
                "risk": "High Risk",
                "tested_url": tested_url,
            }

        # Parametre yoktuysa birkaç yaygın parametre adıyla daha dene
        if not qs:
            for param in _COMMON_PARAMS[1:]:  # q zaten denendi
                extra = f"{param}={quote(XSS_PAYLOAD)}"
                sep = "&" if parsed.query else "?"
                alt_url = url + sep + extra
                if _test_one_url(alt_url):
                    return {
                        "xss_found": True,
                        "confidence": 0.85,
                        "risk": "High Risk",
                        "tested_url": alt_url,
                    }

        return {
            "xss_found": False,
            "confidence": 0.2,
            "risk": "Low Risk",
            "tested_url": tested_url,
        }

    except Exception as e:
        return {
            "xss_found": False,
            "confidence": 0.0,
            "risk": "Unknown",
            "error": str(e),
        }
