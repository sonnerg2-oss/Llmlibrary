"""Live online book metadata & JPG cover fetcher (OpenLibrary + Google Books)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from engine.cover_store import is_valid_jpeg_bytes

USER_AGENT = "LibrarySidecar/1.0 (+http://localhost:8090)"


def _http_get(url: str, timeout: int = 8) -> Tuple[Optional[bytes], Optional[str]]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}"
    except Exception as exc:
        return None, str(exc)


def fetch_openlibrary(isbn13: str, timeout: int = 8) -> Optional[Dict[str, Any]]:
    url = (
        "https://openlibrary.org/api/books?"
        + urllib.parse.urlencode({"bibkeys": f"ISBN:{isbn13}", "format": "json", "jscmd": "data"})
    )
    raw, err = _http_get(url, timeout=timeout)
    if err or not raw:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    entry = data.get(f"ISBN:{isbn13}")
    if not isinstance(entry, dict):
        return None

    authors = [a.get("name", "").strip() for a in entry.get("authors", []) if isinstance(a, dict) and a.get("name")]
    publishers = [
        p.get("name", "").strip() for p in entry.get("publishers", []) if isinstance(p, dict) and p.get("name")
    ]
    subjects = [
        s.get("name", "").strip() for s in entry.get("subjects", [])[:8] if isinstance(s, dict) and s.get("name")
    ]
    cover = entry.get("cover") or {}
    cover_url = cover.get("large") or cover.get("medium") or f"https://covers.openlibrary.org/b/isbn/{isbn13}-L.jpg?default=false"

    notes = entry.get("notes")
    if isinstance(notes, dict):
        description = notes.get("value", "")
    elif isinstance(notes, str):
        description = notes
    else:
        description = ""

    return {
        "provider": "openlibrary",
        "title": entry.get("title", "").strip(),
        "authors": authors,
        "publisher": publishers[0] if publishers else "",
        "publish_year": str(entry.get("publish_date", "")).strip(),
        "page_count": entry.get("number_of_pages"),
        "language": "",
        "subjects": subjects,
        "description": description.strip(),
        "cover_url": cover_url,
    }


def fetch_google_books(isbn13: str, timeout: int = 8) -> Optional[Dict[str, Any]]:
    url = "https://www.googleapis.com/books/v1/volumes?" + urllib.parse.urlencode({"q": f"isbn:{isbn13}"})
    raw, err = _http_get(url, timeout=timeout)
    if err or not raw:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    items = data.get("items") or []
    if not items:
        return None
    vol = items[0].get("volumeInfo") or {}
    img_links = vol.get("imageLinks") or {}
    cover_url = img_links.get("thumbnail") or img_links.get("smallThumbnail") or ""
    if cover_url.startswith("http://"):
        cover_url = "https://" + cover_url[len("http://"):]

    return {
        "provider": "google_books",
        "title": str(vol.get("title", "")).strip(),
        "authors": [str(a).strip() for a in (vol.get("authors") or []) if str(a).strip()],
        "publisher": str(vol.get("publisher", "")).strip(),
        "publish_year": str(vol.get("publishedDate", "")).strip(),
        "page_count": vol.get("pageCount"),
        "language": str(vol.get("language", "")).strip(),
        "subjects": [str(c).strip() for c in (vol.get("categories") or []) if str(c).strip()],
        "description": str(vol.get("description", "")).strip(),
        "cover_url": cover_url,
    }


def lookup_isbn_metadata(isbn13: str, providers: Optional[List[str]] = None, timeout: int = 8) -> Dict[str, Any]:
    """Query configured live metadata APIs and merge the cleanest factual fields."""
    providers = providers or ["openlibrary", "google_books"]
    merged: Dict[str, Any] = {
        "found": False,
        "providers_checked": [],
        "providers_hit": [],
        "title": "",
        "authors": [],
        "publisher": "",
        "publish_year": "",
        "page_count": None,
        "language": "",
        "subjects": [],
        "description": "",
        "cover_urls": [],
    }

    fetchers = {
        "openlibrary": fetch_openlibrary,
        "google_books": fetch_google_books,
    }

    for name in providers:
        fn = fetchers.get(name)
        if not fn:
            continue
        merged["providers_checked"].append(name)
        res = fn(isbn13, timeout=timeout)
        if not res:
            continue
        merged["found"] = True
        merged["providers_hit"].append(name)
        if not merged["title"] and res.get("title"):
            merged["title"] = res["title"]
        if not merged["authors"] and res.get("authors"):
            merged["authors"] = res["authors"]
        if not merged["publisher"] and res.get("publisher"):
            merged["publisher"] = res["publisher"]
        if not merged["publish_year"] and res.get("publish_year"):
            merged["publish_year"] = res["publish_year"]
        if not merged["page_count"] and res.get("page_count"):
            merged["page_count"] = res["page_count"]
        if not merged["language"] and res.get("language"):
            merged["language"] = res["language"]
        if not merged["description"] and res.get("description"):
            merged["description"] = res["description"]
        for subj in res.get("subjects") or []:
            if subj not in merged["subjects"]:
                merged["subjects"].append(subj)
        if res.get("cover_url") and res["cover_url"] not in merged["cover_urls"]:
            merged["cover_urls"].append(res["cover_url"])

    # Always include OpenLibrary direct cover endpoint as fallback candidate
    ol_direct = f"https://covers.openlibrary.org/b/isbn/{isbn13}-L.jpg?default=false"
    if ol_direct not in merged["cover_urls"]:
        merged["cover_urls"].append(ol_direct)

    return merged


def download_cover_jpg(cover_urls: List[str], timeout: int = 8) -> Tuple[Optional[bytes], Optional[str]]:
    """Try candidate cover URLs and return the first verified JPEG byte stream."""
    for url in cover_urls or []:
        if not url:
            continue
        raw, err = _http_get(url, timeout=timeout)
        if err or not raw:
            continue
        if is_valid_jpeg_bytes(raw) and len(raw) >= 1024:
            return raw, url
    return None, None
