import os
import requests
import re

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")

# Simple denylist as extra precaution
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
]
DISALLOWED_RE = re.compile("|".join(DISALLOWED_PATTERNS), re.I)


def check_moderation_openai(text: str) -> bool:
    """Return True if content is allowed per OpenAI moderation (not flagged)."""
    if not OPENAI_API_KEY:
        return True
    url = "https://api.openai.com/v1/moderations"
    headers = {"Authorization": f"Bearer {OPENAI_API_KEY}"}
    try:
        resp = requests.post(url, headers=headers, json={"input": text}, timeout=8)
        resp.raise_for_status()
        data = resp.json()
        # Simple: if any category flagged, disallow
        results = data.get("results") or []
        if not results:
            return True
        r = results[0]
        return not r.get("flagged", False)
    except Exception:
        # On error, be conservative but allow to avoid blocking in POC
        return True


def is_text_safe(text: str) -> bool:
    """Combined safety check: denylist + OpenAI moderation if available."""
    if DISALLOWED_RE.search(text):
        return False
    return check_moderation_openai(text)

