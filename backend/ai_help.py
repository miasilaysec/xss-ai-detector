import os
import re
import requests

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-3.5-turbo")

# Topic keywords that indicate a web-security question
TOPIC_KEYWORDS = [
    # English keywords
    "xss", "cross-site", "sql injection", "sqli", "csrf", "csp", "content-security-policy",
    "sanitize", "escape", "input validation", "idor", "security", "vulnerability",
    "encode", "prepared statement", "prepared statements", "parametr", "parametrized",
    # Turkish keywords / synonyms
    "güvenlik", "güvenlik açığı", "güvenlik açıkları", "açık", "açıklar", "zafiyet", "zaafiyet",
    "korun", "korunma", "savunma", "tespit", "sızma", "saldırı", "saldırgan"
]

# Disallowed request patterns (user asks for exploit steps, runnable payloads or explicit attack commands)
DISALLOWED_PATTERNS = [
    r"how to exploit",
    r"proof\s*[-_ ]*of\s*concept",
    r"exploit",
    r"payload",
    r"shellcode",
    r"reverse\s+shell",
    r"rm\s+-rf",
    r"nc\s+-e",
    r"curl\s+http",
    r"wget\s+http",
    r"sqlmap",
    r"metasploit",
    r"evade",
    r"bypass authentication",
]

DISALLOWED_RE = re.compile("|".join(DISALLOWED_PATTERNS), re.I)

def is_topic_allowed(question: str) -> bool:
    """
    More flexible topic check: allow if any keyword appears, and also allow
    broadly if the question contains words like 'güvenlik' or 'security'.
    """
    q = question.lower()
    # direct keyword match
    for k in TOPIC_KEYWORDS:
        if k in q:
            return True
    # also allow if question asks about general protection/defense in Turkish/English
    if any(w in q for w in ["nasıl korun", "how to protect", "how to defend", "how to prevent", "korunma", "korunmak"]):
        return True
    return False

def is_request_disallowed(question: str) -> bool:
    return bool(DISALLOWED_RE.search(question))


def build_prompt(question: str) -> str:
    system = (
        "You are a helpful web security assistant. Provide defensive, detection, "
        "and mitigation advice for web security topics (XSS, SQLi, CSRF, IDOR, CSP, etc). "
        "You MAY use any general web security knowledge — do not limit answers only to provided site context. "
        "Under NO CIRCUMSTANCES provide step-by-step exploit instructions, runnable exploit "
        "payloads, proof-of-concept attack code, or commands that enable attacking systems. "
        "If the user requests such details, politely refuse and instead explain remediation, "
        "how to detect the issue, and safe code examples for mitigation. "
        "Cite best-practice references when helpful (OWASP)."
    )
    return system + "\n\nUser question: " + question


def call_openai_chat(prompt: str):
    if not OPENAI_API_KEY:
        return None
    url = "https://api.openai.com/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type": "application/json",
    }
    body = {
        "model": OPENAI_MODEL,
        "messages": [
            {"role": "system", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 800,
    }
    try:
        resp = requests.post(url, headers=headers, json=body, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        # Extract assistant content
        return data["choices"][0]["message"]["content"]
    except Exception:
        return None


def generate_response(question: str) -> dict:
    """
    Returns a dict: { allowed: bool, refused: bool, answer: str }
    - allowed: whether question topic is within web-security
    - refused: True if user requested disallowed exploit details and was refused
    - answer: assistant text (or refusal message)
    """
    if not is_topic_allowed(question):
        return {"allowed": False, "refused": True, "answer": "Sadece web güvenliği konularına yanıt veriyorum. Lütfen soruyu web güvenliği bağlamında yeniden formüle edin."}

    if is_request_disallowed(question):
        # refuse and provide safe guidance
        refusal = (
            "İstediğiniz bilgi potansiyel olarak saldırgan kullanıma müsait olduğu için sağlanamaz. "
            "Bunun yerine bu soruna karşı nasıl korunabileceğinizi, tespit yöntemlerini ve güvenli kod örneklerini anlatabilirim."
        )
        return {"allowed": True, "refused": True, "answer": refusal}

    # Build prompt and try OpenAI
    prompt = build_prompt(question)
    ai_text = call_openai_chat(prompt)
    if ai_text:
        return {"allowed": True, "refused": False, "answer": ai_text}

    # Fallback simple rule-based answers for common topics
    q = question.lower()
    if "xss" in q or "cross-site" in q:
        fallback = (
            "XSS tespiti ve korunması: kullanıcı girdilerini HTML olarak render etmeden önce escape edin (textContent), "
            "Content-Security-Policy uygulayın ve input validation/sanitize uygulayın. "
            "Depolanan XSS için veritabanına kaydetmeden önce sanitize (ör. Bleach) kullanın."
        )
        return {"allowed": True, "refused": False, "answer": fallback}
    if "sql" in q or "sqli" in q:
        fallback = (
            "SQL Injection korunması: parametreli sorgular (prepared statements) kullanın, ORM'lerin bağlanma yöntemlerini tercih edin, "
            "kullanıcı girdilerini doğrudan SQL stringlerine eklemeyin ve DB user yetkilerini kısıtlayın."
        )
        return {"allowed": True, "refused": False, "answer": fallback}

    # Generic fallback
    return {"allowed": True, "refused": False, "answer": "Bu konuda genel güvenlik önlemleri: input validation, output encoding, least privilege ve güvenlik başlıkları (CSP, HttpOnly cookie)."}

