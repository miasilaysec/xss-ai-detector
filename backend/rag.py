import os
from pathlib import Path
import re
import json

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import linear_kernel
    SKLEARN_AVAILABLE = True
except Exception:
    SKLEARN_AVAILABLE = False

DATA_DIR = Path(__file__).parent
RAG_CACHE = DATA_DIR / "data" / "rag_cache.json"


def _extract_text_from_html(html: str) -> str:
    # crude strip tags
    text = re.sub(r"<script[\s\S]*?</script>", "", html, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def build_rag_index():
    """
    Build a simple TF-IDF index over templates/tutorials and save cache.
    """
    if not SKLEARN_AVAILABLE:
        return None
    templates_dir = DATA_DIR / "templates"
    docs = []
    sources = []
    for p in templates_dir.glob("*.html"):
        try:
            s = p.read_text(encoding="utf-8")
            txt = _extract_text_from_html(s)
            if not txt:
                continue
            docs.append(txt)
            sources.append(str(p.name))
        except Exception:
            continue
    if not docs:
        return None
    vectorizer = TfidfVectorizer(stop_words="english", max_features=20000)
    X = vectorizer.fit_transform(docs)
    # save cache
    RAG_CACHE.parent.mkdir(parents=True, exist_ok=True)
    with open(RAG_CACHE, "w", encoding="utf-8") as f:
        json.dump({"sources": sources}, f)
    return {"vectorizer": vectorizer, "X": X, "docs": docs, "sources": sources}


# keep in-memory index
_RAG_INDEX = None


def ensure_rag():
    global _RAG_INDEX
    if _RAG_INDEX is None:
        _RAG_INDEX = build_rag_index()
    return _RAG_INDEX


def query_rag(question: str, top_k: int = 3):
    """
    Return list of (source, excerpt, score)
    """
    idx = ensure_rag()
    if not idx:
        return []
    if not SKLEARN_AVAILABLE:
        return []
    vec = idx["vectorizer"].transform([question])
    sims = linear_kernel(vec, idx["X"]).flatten()
    topn = sims.argsort()[::-1][:top_k]
    results = []
    for i in topn:
        results.append({"source": idx["sources"][i], "excerpt": idx["docs"][i][:400], "score": float(sims[i])})
    return results

