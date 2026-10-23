import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse
from collections import deque

# Tarama sırasında aynı URL'ye tekrar gitmemek için normalleştir (fragment çıkar, trailing slash vb.)
def _normalize_url(u: str, base: str) -> str:
    try:
        full = urljoin(base, u)
        parsed = urlparse(full)
        # Fragment'i atla (aynı sayfa)
        path = parsed.path.rstrip("/") or "/"
        normalized = urlunparse((
            parsed.scheme or "https",
            parsed.netloc,
            path,
            parsed.params,
            parsed.query,
            "",  # fragment
        ))
        return normalized
    except Exception:
        return ""


def _same_origin(base_url: str, other_url: str) -> bool:
    try:
        return urlparse(base_url).netloc.lower() == urlparse(other_url).netloc.lower()
    except Exception:
        return False


def _extract_links(soup: BeautifulSoup, current_url: str) -> set:
    """Sayfadaki tüm <a href> ve isteğe bağlı <form action> linklerini toplar."""
    links = set()
    for a in soup.find_all("a", href=True):
        href = (a["href"] or "").strip()
        if href.startswith("#") or href.lower().startswith("javascript:"):
            continue
        full = _normalize_url(href, current_url)
        if full and _same_origin(current_url, full):
            links.add(full)
    for form in soup.find_all("form", action=True):
        action = (form["action"] or "").strip()
        if action:
            full = _normalize_url(action, current_url)
            if full and _same_origin(current_url, full):
                links.add(full)
    return links


def crawl_all(base_url: str, max_pages: int = 500, timeout: int = 8) -> list[str]:
    """
    Hedef URL'den başlayarak aynı sitedeki tüm sayfaları BFS ile keşfeder.
    max_pages: Maksimum ziyaret edilecek sayfa sayısı (sonsuz döngüyü önler).
    """
    base_url = _normalize_url(base_url, base_url)
    if not base_url:
        return []

    visited = {base_url}
    queue = deque([base_url])
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"})

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True)
            resp.raise_for_status()
            if "text/html" not in (resp.headers.get("Content-Type") or "").lower():
                continue
            soup = BeautifulSoup(resp.text, "html.parser")
            for link in _extract_links(soup, url):
                if link not in visited and len(visited) < max_pages:
                    visited.add(link)
                    queue.append(link)
        except Exception:
            continue

    return list(visited)


def crawl_links(base_url: str, max_pages: int = 15) -> list[str]:
    """
    Tek sayfa üzerinden link toplar (geriye dönük uyumluluk).
    Tüm site taraması için crawl_all kullanın.
    """
    return crawl_all(base_url, max_pages=max_pages)
