import csv
import os
import re
import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "model", "sqlinj")

SQL_ERROR_PATTERNS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlstate",
    "odbc",
    "jdbc",
    "psql:",
    "sqlite",
    "syntax error",
    "mysql_fetch",
    "pg_query",
    "ora-",
]

SQLI_TYPES = {
    "error_based": "Error-Based SQLi",
    "time_based": "Time-Based SQLi",
    "boolean_based": "Boolean-Based SQLi",
    "union_based": "Union-Based SQLi",
    "unknown": "Unknown",
}

SQLI_TEXT_PATTERNS = {
    "error_based": [
        r"sqlstate",
        r"syntax error",
        r"mysql_fetch",
        r"pg_query",
        r"ora-",
        r"odbc",
        r"jdbc",
    ],
    "time_based": [
        r"\bsleep\s*\(",
        r"\bpg_sleep\s*\(",
        r"\bbenchmark\s*\(",
        r"\bwaitfor\s+delay\b",
    ],
    "boolean_based": [
        r"\bor\b\s*1\s*=\s*1\b",
        r"\band\b\s*1\s*=\s*1\b",
        r"\bor\b\s*'1'\s*=\s*'1'\b",
        r'\bor\b\s*"1"\s*=\s*"1"\b',
        r"\b'?\d+'?\s*=\s*'?\d+'?\b",
    ],
    "union_based": [
        r"\bunion\b\s+select\b",
    ],
}

SQLI_SAFE_PATTERNS = [
    (r"\bprepare\s*\(", "Prepared statements kullanılıyor"),
    (r"\bexecute\s*\(", "Parametreli execute kullanılıyor"),
    (r"\bbindparam\s*\(", "BindParam kullanılıyor"),
    (r"\bbindvalue\s*\(", "BindValue kullanılıyor"),
    (r"\bparameterized\b", "Parametreli sorgu ifadesi var"),
    (r":\w+", "Named placeholder kullanılıyor (:id)"),
    (r"\?\s*(,|\)|;)", "Positional placeholder kullanılıyor (?)"),
    (r"\(int\)\s*\$_get", "Input type-cast ediliyor (int)"),
    (r"\bintval\s*\(", "Input intval ile temizleniyor"),
]

SQLI_DANGEROUS_CODE_PATTERNS = [
    (r"\$_get\s*\[.*?\]", "Kullanıcı girdisi doğrudan kullanılıyor"),
    (r"\$_post\s*\[.*?\]", "Kullanıcı girdisi doğrudan kullanılıyor"),
    (r"\$_request\s*\[.*?\]", "Kullanıcı girdisi doğrudan kullanılıyor"),
    (r"\bselect\b.*\$_(get|post|request)", "Sorgu içine kullanıcı girdisi ekleniyor"),
    (r"\bselect\b.*\.", "String birleştirme ile sorgu kuruluyor"),
]


def _parse_bool(value: str) -> bool:
    try:
        return float(value) == 1.0
    except Exception:
        return str(value).strip().lower() in {"1", "true", "yes"}


def load_sqli_payloads(limit: int = 20) -> list[str]:
    payloads = []
    if not os.path.isdir(DATASET_DIR):
        return payloads

    for filename in os.listdir(DATASET_DIR):
        if not filename.lower().endswith(".csv"):
            continue

        path = os.path.join(DATASET_DIR, filename)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if "SQLInjection" in row and _parse_bool(row.get("SQLInjection", "")):
                        sentence = (row.get("Sentence") or "").strip()
                        if sentence and sentence not in payloads:
                            payloads.append(sentence)
                    if len(payloads) >= limit:
                        return payloads
        except Exception:
            continue

    return payloads


def inject_sqli_payload(url: str, payload: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)

    if not qs:
        qs = {"id": payload}
    else:
        for key in qs:
            qs[key] = payload

    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _build_type_scores(detected_key: str | None, confidence: float) -> dict:
    base = {
        SQLI_TYPES["error_based"]: 0,
        SQLI_TYPES["time_based"]: 0,
        SQLI_TYPES["boolean_based"]: 0,
        SQLI_TYPES["union_based"]: 0,
    }
    if detected_key and detected_key in SQLI_TYPES:
        label = SQLI_TYPES[detected_key]
        base[label] = int(round(confidence * 100))
    return base


def analyze_sqli_payload(payload: str) -> dict:
    text = (payload or "").strip().lower()
    if not text:
        return {
            "sqli_found": False,
            "confidence": 0.0,
            "risk": "Unknown",
            "matched_pattern": "empty_input",
            "sqli_type": SQLI_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
        }

    detected_key = None
    matched = None
    evidence = []
    safe_reasons = []

    for pat, reason in SQLI_SAFE_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            safe_reasons.append(reason)

    dangerous_hits = []
    for pat, reason in SQLI_DANGEROUS_CODE_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            dangerous_hits.append(reason)

    # Dataset-based quick match (substring), lower confidence
    try:
        dataset_payloads = load_sqli_payloads(limit=200)
        for sample in dataset_payloads:
            sample_norm = (sample or "").strip().lower()
            if sample_norm and sample_norm in text:
                detected_key = "boolean_based"
                matched = f"dataset_match:{sample_norm[:60]}"
                evidence.append("Dataset ile eşleşen payload bulundu")
                break
    except Exception:
        pass

    if not detected_key:
        for key, patterns in SQLI_TEXT_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, text, re.IGNORECASE):
                    detected_key = key
                    matched = pat
                    evidence.append(f"Pattern eşleşmesi: {pat}")
                    break
            if detected_key:
                break

    if safe_reasons and not detected_key and not dangerous_hits:
        return {
            "sqli_found": False,
            "confidence": 0.1,
            "risk": "Low Risk",
            "matched_pattern": "parameterized_query",
            "sqli_type": SQLI_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
            "safe_reasons": safe_reasons,
            "evidence": [],
        }

    if detected_key == "error_based":
        confidence = 0.9
        risk = "High Risk"
    elif detected_key in {"time_based", "union_based"}:
        confidence = 0.8
        risk = "High Risk"
    elif detected_key == "boolean_based":
        confidence = 0.7
        risk = "Medium Risk"
    else:
        confidence = 0.2
        risk = "Low Risk"

    if dangerous_hits:
        evidence.extend(dangerous_hits)

    return {
        "sqli_found": detected_key is not None,
        "confidence": confidence,
        "risk": risk,
        "matched_pattern": matched or "no_pattern",
        "sqli_type": SQLI_TYPES.get(detected_key or "unknown"),
        "type_scores": _build_type_scores(detected_key, confidence),
        "safe_reasons": safe_reasons,
        "evidence": evidence,
    }


def active_sqli_test(url: str) -> dict:
    try:
        baseline_start = time.perf_counter()
        baseline_res = requests.get(url, timeout=6)
        baseline_time = time.perf_counter() - baseline_start
        baseline_len = len(baseline_res.text or "")

        payloads = load_sqli_payloads(limit=20)
        tested_payloads = []

        for payload in payloads:
            test_url = inject_sqli_payload(url, payload)
            tested_payloads.append(payload)

            start = time.perf_counter()
            response = requests.get(test_url, timeout=8)
            elapsed = time.perf_counter() - start

            body = (response.text or "").lower()
            status = response.status_code

            matched = next((p for p in SQL_ERROR_PATTERNS if p in body), None)
            if matched or status >= 500:
                confidence = 0.9
                return {
                    "sqli_found": True,
                    "confidence": confidence,
                    "risk": "High Risk",
                    "tested_url": test_url,
                    "matched_pattern": matched or f"http_{status}",
                    "sqli_type": SQLI_TYPES["error_based"],
                    "type_scores": _build_type_scores("error_based", confidence),
                    "tested_payloads": tested_payloads,
                }

            if elapsed - baseline_time > 3.0:
                confidence = 0.7
                return {
                    "sqli_found": True,
                    "confidence": confidence,
                    "risk": "Medium Risk",
                    "tested_url": test_url,
                    "matched_pattern": "time_delay",
                    "sqli_type": SQLI_TYPES["time_based"],
                    "type_scores": _build_type_scores("time_based", confidence),
                    "tested_payloads": tested_payloads,
                }

            if abs(len(response.text or "") - baseline_len) > 2000:
                confidence = 0.6
                return {
                    "sqli_found": True,
                    "confidence": confidence,
                    "risk": "Medium Risk",
                    "tested_url": test_url,
                    "matched_pattern": "response_delta",
                    "sqli_type": SQLI_TYPES["boolean_based"],
                    "type_scores": _build_type_scores("boolean_based", confidence),
                    "tested_payloads": tested_payloads,
                }

        return {
            "sqli_found": False,
            "confidence": 0.2,
            "risk": "Low Risk",
            "sqli_type": SQLI_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
            "tested_payloads": tested_payloads,
        }

    except Exception as e:
        return {
            "sqli_found": False,
            "confidence": 0.0,
            "risk": "Unknown",
            "error": str(e),
            "sqli_type": SQLI_TYPES["unknown"],
            "type_scores": _build_type_scores(None, 0.0),
        }
