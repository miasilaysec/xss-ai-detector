import requests
import pickle
import os

from .features import extract_xss_features
from .crawler import crawl_links, crawl_all
from .logger import log_scan
from backend.xss_active_check import active_xss_test  # 🔥 AKTİF TEST
from backend.sqli_active_check import active_sqli_test

# ==============================
# MODEL YÜKLEME
# ==============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "xss_model.pkl")

vectorizer = None
model = None

if os.path.exists(MODEL_PATH) and os.path.getsize(MODEL_PATH) > 0:
    with open(MODEL_PATH, "rb") as f:
        vectorizer, model = pickle.load(f)

# ==============================
# AI TAHMİN (PASİF)
# ==============================
def predict_xss(text: str):
    if not model:
        return "Unknown", None

    X = vectorizer.transform([text])
    prob = model.predict_proba(X)[0][1]

    if prob >= 0.8:
        return "High", round(prob, 2)
    elif prob >= 0.4:
        return "Medium", round(prob, 2)
    else:
        return "Low", round(prob, 2)

# ==============================
# TEK SAYFA PASİF ANALİZ
# ==============================
def analyze_page(url):
    res = requests.get(url, timeout=5)
    html = res.text

    features = extract_xss_features(html)
    risk, confidence = predict_xss(html)

    reasons = []
    for k, v in features.items():
        if v > 0:
            reasons.append(f"{k} → {v}")

    return {
        "url": url,
        "risk": risk,
        "confidence": confidence,
        "signals": features,
        "reasons": reasons,
        "analysis_type": "passive"
    }

# ==============================
# ANA TARAMA (TÜM SAYFALAR – PASİF + AKTİF)
# ==============================
def scan_url(url: str, max_crawl_pages: int = 500):
    """
    Hedef sitedeki tüm sayfaları keşfeder, her sayfada pasif + aktif XSS testi yapar.
    max_crawl_pages: Maksimum taranacak sayfa sayısı (varsayılan 500).
    """
    # Tüm sayfaları BFS ile keşfet (ana URL + sitedeki tüm linkler)
    pages = crawl_all(url, max_pages=max_crawl_pages)
    if not pages:
        pages = [url]

    passive_results = []
    active_tests = []  # Her sayfa için aktif XSS sonucu
    highest_passive = {"risk": "Low", "confidence": 0}
    highest_active = {"risk": "Low Risk", "confidence": 0}

    for page_url in pages:
        # 🔹 PASİF ANALİZ (her sayfa)
        try:
            result = analyze_page(page_url)
            passive_results.append(result)
            if result.get("confidence") and result["confidence"] > highest_passive.get("confidence") or 0:
                highest_passive = result
        except Exception:
            pass

        # 🔥 AKTİF XSS TEST (her sayfa)
        try:
            active_result = active_xss_test(page_url)
            active_result["tested_url"] = active_result.get("tested_url") or page_url
            active_tests.append(active_result)
            conf = active_result.get("confidence") or 0
            if conf > (highest_active.get("confidence") or 0):
                highest_active = active_result
        except Exception:
            active_tests.append({
                "xss_found": False,
                "confidence": 0,
                "risk": "Unknown",
                "tested_url": page_url,
            })

    # En riskli sayfa: aktif test öncelikli
    most_risky_page = {
        "url": highest_active.get("tested_url", url),
        "risk": highest_active.get("risk", "Low Risk"),
        "confidence": highest_active.get("confidence", 0),
        "analysis_type": "active",
    }

    final_result = {
        "scanned_pages": len(pages),
        "most_risky_page": most_risky_page,
        "passive_analysis": passive_results,
        "active_test": highest_active,  # geriye dönük uyumluluk (tek özet)
        "active_tests": active_tests,  # her sayfa için aktif test sonucu
    }

    log_scan({"target": url, "summary": final_result})
    return final_result


# ==============================
# SQLi AKTİF TARAMA
# ==============================
def scan_url_sqli(url: str):
    active_result = active_sqli_test(url)

    most_risky_page = {
        "url": url,
        "risk": active_result["risk"],
        "confidence": active_result["confidence"],
        "analysis_type": "active"
    }

    final_result = {
        "scanned_pages": 1,
        "most_risky_page": most_risky_page,
        "active_test": active_result
    }

    log_scan({
        "target": url,
        "summary": final_result
    })

    return final_result
