"""Canonical Hybrid Library Cataloger (v5_canonical pattern).

Layers:
  1. Pre-Gate (0 ms): Deterministic signal detection + ISBN validation.
  2. Local LLM (Ollama gemma3:4b):
       - Vision OCR mode (when phone sends JPG cover photo)
       - Canonical Cataloging mode (Dewey class, category, summary, keywords)
  3. Post-Gate (0 ms): Config-driven Dewey validation, set-difference missing signals,
       anti-hallucination ISBN guard.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

from engine.isbn_utils import extract_isbn_from_text, normalize_barcode


def get_ollama_config(config: Dict[str, Any]) -> Dict[str, Any]:
    cfg = dict(config.get("ollama", {}))
    if os.environ.get("OLLAMA_URL"):
        cfg["url"] = os.environ["OLLAMA_URL"]
    if os.environ.get("OLLAMA_MODEL"):
        cfg["model"] = os.environ["OLLAMA_MODEL"]
    if os.environ.get("OLLAMA_API_KEY"):
        cfg["api_key"] = os.environ["OLLAMA_API_KEY"]
    return cfg


def detect_present_book_signals(record: Dict[str, Any]) -> Set[str]:
    present: Set[str] = set()
    if record.get("isbn13"):
        present.add("ISBN")
    if str(record.get("title") or "").strip():
        present.add("TITLE")
    if record.get("authors"):
        present.add("AUTHOR")
    if str(record.get("publisher") or "").strip():
        present.add("PUBLISHER")
    if str(record.get("publish_year") or "").strip():
        present.add("PUBLISH_YEAR")
    if str(record.get("description") or "").strip():
        present.add("DESCRIPTION")
    if str(record.get("cover_jpg_path") or "").strip():
        present.add("COVER_JPG")
    if str(record.get("language") or "").strip():
        present.add("LANGUAGE")
    return present


def check_ollama_health(ollama_url: str, timeout: int = 2, api_key: Optional[str] = None) -> Tuple[bool, List[str]]:
    tags_url = ollama_url.replace("/api/chat", "/api/tags")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(tags_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name", "") for m in data.get("models", []) if isinstance(m, dict)]
        return True, models
    except Exception:
        return False, []


def call_ollama_json(
    payload: Dict[str, Any],
    ollama_url: str,
    timeout: int = 120,
    api_key: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str], float]:
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(
        ollama_url,
        data=data,
        headers=headers,
        method="POST",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return None, f"Ollama HTTP {exc.code}", time.monotonic() - t0
    except Exception as exc:
        return None, f"Ollama Connection Error: {exc}", time.monotonic() - t0
    elapsed = time.monotonic() - t0

    try:
        outer = json.loads(raw)
        content = outer.get("message", {}).get("content", "")
        parsed = json.loads(content)
        return parsed, None, elapsed
    except Exception as exc:
        return None, f"Ollama JSON Parse Error: {exc}", elapsed


def analyze_cover_jpg_with_vision(
    jpeg_bytes: bytes,
    config: Dict[str, Any],
) -> Tuple[Optional[Dict[str, Any]], Optional[str], float]:
    """Use local gemma3:4b vision capability to extract printed fields from a book cover JPG."""
    ollama_cfg = get_ollama_config(config)
    b64_img = base64.b64encode(jpeg_bytes).decode("ascii")

    schema = {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "authors": {"type": "array", "items": {"type": "string"}},
            "publisher": {"type": "string"},
            "isbn_visible": {"type": "string"},
            "language": {"type": "string"},
            "summary_hint": {"type": "string"},
        },
        "required": ["title", "authors", "publisher", "isbn_visible", "language", "summary_hint"],
    }

    payload = {
        "model": ollama_cfg.get("model", "gemma3:4b"),
        "stream": False,
        "options": {"temperature": 0.0, "num_predict": 300},
        "format": schema,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a strict book cover OCR extractor. Read ONLY text visibly printed on the book cover "
                    "or back cover image. Never guess or invent missing fields; leave unknown strings empty."
                ),
            },
            {
                "role": "user",
                "content": "Extract title, authors, publisher, visible ISBN/barcode digits, language code (tr/en/etc), and a 1-sentence hint from this book image.",
                "images": [b64_img],
            },
        ],
    }

    parsed, err, elapsed = call_ollama_json(
        payload,
        ollama_url=ollama_cfg.get("url", "http://localhost:11434/api/chat"),
        timeout=int(ollama_cfg.get("timeout_sec", 120)),
        api_key=ollama_cfg.get("api_key"),
    )
    if err or not isinstance(parsed, dict):
        return None, err, elapsed

    # Anti-hallucination ISBN guard on Vision output
    vis_isbn = str(parsed.get("isbn_visible") or "").strip()
    validated_isbn = None
    if vis_isbn:
        info = normalize_barcode(vis_isbn)
        if info["valid"] and info["is_book_isbn"]:
            validated_isbn = info["isbn13"]
        else:
            validated_isbn = extract_isbn_from_text(vis_isbn)

    parsed["validated_isbn13"] = validated_isbn
    return parsed, None, elapsed


def build_catalog_payload(book_context: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    dewey_codes = sorted(list((config.get("dewey_classes") or {}).keys()))
    categories = list(config.get("canonical_categories") or ["FICTION", "NON_FICTION", "UNKNOWN"])
    ollama_cfg = get_ollama_config(config)

    dewey_desc = "\n".join(
        f"- {code}: {label}" for code, label in sorted((config.get("dewey_classes") or {}).items())
    )

    schema = {
        "type": "object",
        "properties": {
            "dewey_code": {"type": "string", "enum": dewey_codes},
            "category": {"type": "string", "enum": categories},
            "summary": {"type": "array", "items": {"type": "string"}},
            "keywords": {"type": "array", "items": {"type": "string"}},
            "suggested_title": {"type": "string"},
            "suggested_authors": {"type": "array", "items": {"type": "string"}},
            "suggested_publisher": {"type": "string"},
            "suggested_publish_year": {"type": "string"},
            "suggested_language": {"type": "string"},
            "suggested_description": {"type": "string"},
        },
        "required": ["dewey_code", "category", "summary", "keywords"],
    }

    system_prompt = (
        "You are a deterministic library cataloging assistant. Rely on the provided book metadata and "
        "bibliographic knowledge when filling empty fields; never invent ISBNs.\n"
        f"ALLOWED DEWEY TOP-LEVEL CLASSES:\n{dewey_desc}\n"
        "CONSTRAINTS:\n"
        "- summary: 1 to 3 concise factual sentences in Turkish.\n"
        "- keywords: 3 to 5 concise subject tags.\n"
        "- Choose the exact dewey_code and category from the schema enum.\n"
        "- Only fill suggested_* fields for items that are currently Unknown/None/empty in the input (leave empty string/array if already provided or uncertain)."
    )

    user_prompt = (
        f"ISBN-13: {book_context.get('isbn13') or 'None'}\n"
        f"Title: {book_context.get('title') or 'Unknown'}\n"
        f"Authors: {', '.join(book_context.get('authors') or []) or 'Unknown'}\n"
        f"Publisher: {book_context.get('publisher') or 'Unknown'}\n"
        f"Publish Year: {book_context.get('publish_year') or 'Unknown'}\n"
        f"Language: {book_context.get('language') or 'Unknown'}\n"
        f"Subjects: {', '.join(book_context.get('subjects') or []) or 'None'}\n"
        f"Description: {book_context.get('description') or 'None'}\n"
        "Return canonical cataloging JSON and fill any missing publication fields."
    )

    return {
        "model": ollama_cfg.get("model", "gemma3:4b"),
        "stream": False,
        "options": {"temperature": float(ollama_cfg.get("temperature", 0.0)), "num_predict": 450},
        "format": schema,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }


def deterministic_dewey_fallback(book_context: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    """0 ms deterministic keyword classifier used when LLM is disabled or offline."""
    blob = " ".join(
        [
            str(book_context.get("title") or ""),
            " ".join(book_context.get("subjects") or []),
            str(book_context.get("description") or ""),
        ]
    ).lower()

    rules = [
        ("000", "TECHNICAL", r"\b(python|java|rust|software|yazılım|algoritma|computer|bilgisayar|ai|llm|veri|network)\b"),
        ("100", "NON_FICTION", r"\b(felsefe|psikoloji|philosophy|psychology|etik|zihin)\b"),
        ("300", "NON_FICTION", r"\b(ekonomi|hukuk|sosyoloji|siyaset|economics|law|sociology|finance)\b"),
        ("500", "ACADEMIC", r"\b(fizik|kimya|biyoloji|matematik|physics|mathematics|chemistry|biology|astronomy)\b"),
        ("600", "TECHNICAL", r"\b(tıp|mühendislik|sağlık|medicine|engineering|technology|tarım|gıda)\b"),
        ("700", "NON_FICTION", r"\b(sanat|müzik|sinema|mimari|art|music|cinema|design|photography)\b"),
        ("800", "FICTION", r"\b(roman|hikaye|öykü|şiir|edebiyat|fiction|novel|poetry|literature|polisiye|bilim kurgu)\b"),
        ("900", "NON_FICTION", r"\b(tarih|coğrafya|biyografi|history|geography|biography|osmanlı|cumhuriyet)\b"),
    ]

    dewey_code = "000"
    category = "UNKNOWN"
    for code, cat, pat in rules:
        if re.search(pat, blob):
            dewey_code = code
            category = cat
            break

    title = str(book_context.get("title") or "").strip()
    summary = [f"'{title}' kaydı deterministik kural katmanı ile sınıflandırıldı."] if title else [
        "Yeterli metin bulunmadığından temel kayıt oluşturuldu."
    ]
    keywords = [s for s in (book_context.get("subjects") or [])[:5] if s]
    return {
        "dewey_code": dewey_code,
        "category": category,
        "summary": summary,
        "keywords": keywords,
        "ai_source": "deterministic_fallback",
    }


def apply_catalog_post_gate(
    book_record: Dict[str, Any],
    ai_raw: Optional[Dict[str, Any]],
    config: Dict[str, Any],
    ai_source: str,
) -> Dict[str, Any]:
    """Post-Gate (0 ms): Enforces config Dewey taxonomy, canonical enums, and set-difference missing signals."""
    dewey_map = config.get("dewey_classes") or {"000": "Genel"}
    valid_categories = set(config.get("canonical_categories") or ["UNKNOWN"])
    all_signals = list(config.get("canonical_signals") or [])

    if not isinstance(ai_raw, dict):
        ai_raw = deterministic_dewey_fallback(book_record, config)
        ai_source = "deterministic_fallback"

    dewey_code = str(ai_raw.get("dewey_code") or "").strip()
    if dewey_code not in dewey_map:
        dewey_code = "000"

    category = str(ai_raw.get("category") or "UNKNOWN").strip().upper()
    if category not in valid_categories:
        category = "UNKNOWN"

    summary = [str(x).strip() for x in (ai_raw.get("summary") or []) if str(x).strip()][:3]
    if not summary:
        title = str(book_record.get("title") or "").strip()
        summary = [f"Katalog kaydı: {title}" if title else "Kitap başlığı henüz doğrulanmadı."]

    keywords: List[str] = []
    seen_kw: Set[str] = set()
    for kw in ai_raw.get("keywords") or []:
        s = str(kw).strip()
        if s and s.lower() not in seen_kw:
            seen_kw.add(s.lower())
            keywords.append(s)
        if len(keywords) >= 5:
            break

    def _clean_suggested(val: Any) -> str:
        s = str(val or "").strip()
        if s.lower() in {"", "unknown", "none", "null", "n/a", "bilinmiyor", "yok", "-"}:
            return ""
        return s

    enriched_fields: Dict[str, Any] = {}
    if ai_source == "local_ollama_hybrid":
        s_title = _clean_suggested(ai_raw.get("suggested_title"))
        if not str(book_record.get("title") or "").strip() and s_title:
            enriched_fields["title"] = s_title
        if not (book_record.get("authors") or []):
            s_authors = [_clean_suggested(a) for a in (ai_raw.get("suggested_authors") or [])]
            s_authors = [a for a in s_authors if a]
            if s_authors:
                enriched_fields["authors"] = s_authors
        s_pub = _clean_suggested(ai_raw.get("suggested_publisher"))
        if not str(book_record.get("publisher") or "").strip() and s_pub:
            enriched_fields["publisher"] = s_pub
        s_year = _clean_suggested(ai_raw.get("suggested_publish_year"))
        if not str(book_record.get("publish_year") or "").strip() and s_year:
            enriched_fields["publish_year"] = s_year
        s_lang = _clean_suggested(ai_raw.get("suggested_language"))
        if not str(book_record.get("language") or "").strip() and s_lang:
            enriched_fields["language"] = s_lang.lower()[:5]
        s_desc = _clean_suggested(ai_raw.get("suggested_description"))
        if not str(book_record.get("description") or "").strip() and s_desc:
            enriched_fields["description"] = s_desc

    merged_for_signals = {**book_record, **enriched_fields}
    present = detect_present_book_signals(merged_for_signals)
    missing_signals = [sig for sig in all_signals if sig not in present]

    return {
        "dewey_code": dewey_code,
        "dewey_label": dewey_map.get(dewey_code, "Genel"),
        "category": category,
        "summary": summary,
        "keywords": keywords,
        "enriched_fields": enriched_fields,
        "present_signals": sorted(present),
        "missing_signals": missing_signals,
        "ai_source": ai_source,
    }


def catalog_book_hybrid(
    book_record: Dict[str, Any],
    config: Dict[str, Any],
    use_llm: bool = True,
) -> Tuple[Dict[str, Any], float, Optional[str]]:
    """Run Pre-Gate -> Local Ollama LLM (optional) -> Post-Gate."""
    has_text_anchor = bool(
        str(book_record.get("title") or "").strip()
        or str(book_record.get("description") or "").strip()
        or book_record.get("subjects")
        or str(book_record.get("isbn13") or "").strip()
    )

    if not use_llm or not has_text_anchor:
        fb = deterministic_dewey_fallback(book_record, config)
        gated = apply_catalog_post_gate(book_record, fb, config, ai_source="pre_gate_fallback")
        return gated, 0.0, None

    ollama_cfg = get_ollama_config(config)
    ollama_url = ollama_cfg.get("url", "http://localhost:11434/api/chat")
    api_key = ollama_cfg.get("api_key")

    # Fast Health Check (2s max) to prevent 120s browser hang when Ollama is offline/unreachable
    is_online, _ = check_ollama_health(ollama_url, timeout=2, api_key=api_key)
    if not is_online:
        fb = deterministic_dewey_fallback(book_record, config)
        gated = apply_catalog_post_gate(book_record, fb, config, ai_source="deterministic_fallback")
        return gated, 0.0, "Ollama çevrimdışı/ulaşılamıyor"

    payload = build_catalog_payload(book_record, config)
    parsed, err, elapsed = call_ollama_json(
        payload,
        ollama_url=ollama_url,
        timeout=int(ollama_cfg.get("timeout_sec", 120)),
        api_key=api_key,
    )
    if err or not isinstance(parsed, dict):
        fb = deterministic_dewey_fallback(book_record, config)
        gated = apply_catalog_post_gate(book_record, fb, config, ai_source="deterministic_fallback")
        return gated, elapsed, err

    gated = apply_catalog_post_gate(book_record, parsed, config, ai_source="local_ollama_hybrid")
    return gated, elapsed, None
