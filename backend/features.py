import re

XSS_PATTERNS = [
    r"<script.*?>",
    r"onerror\s*=",
    r"onload\s*=",
    r"javascript:",
    r"alert\s*\(",
    r"<img.*?>",
]

def extract_xss_features(html: str):
    features = {}

    for pattern in XSS_PATTERNS:
        features[pattern] = len(re.findall(pattern, html, re.IGNORECASE))

    features["script_tag_count"] = html.lower().count("<script")
    features["length"] = len(html)

    return features
