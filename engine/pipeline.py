"""Unified 4-layer ingestion pipeline: Pre-Gate -> Metadata/Cover JPG -> LLM -> Post-Gate -> SQLite."""

from __future__ import annotations

import os
import time
from typing import Any, Dict, Optional

from engine.cover_store import decode_base64_image, is_valid_jpeg_bytes, save_cover_jpg
from engine.isbn_utils import normalize_barcode
from engine.llm_cataloger import analyze_cover_jpg_with_vision, catalog_book_hybrid
from engine.metadata_fetcher import download_cover_jpg, lookup_isbn_metadata
from engine.storage import LibraryStore


def ingest_book_request(
    payload: Dict[str, Any],
    config: Dict[str, Any],
    store: LibraryStore,
    base_dir: str = ".",
) -> Dict[str, Any]:
    """Process barcode/ISBN, optional metadata, and optional phone camera JPG."""
    t0 = time.monotonic()

    raw_barcode = str(payload.get("barcode") or payload.get("isbn") or "").strip()
    barcode_info = normalize_barcode(raw_barcode)

    use_llm = bool(payload.get("use_llm", True))
    fetch_online = bool(payload.get("fetch_online", config.get("online_lookup", {}).get("enabled", True)))
    image_b64 = payload.get("image_base64") or ""

    covers_rel = config.get("storage", {}).get("covers_dir", "data/covers")
    covers_dir = covers_rel if os.path.isabs(covers_rel) else os.path.join(base_dir, covers_rel)

    warnings = []
    timings = {}

    # 1. Decode phone camera JPG if provided (or load from cover_jpg_path if passed by batch/CI)
    uploaded_jpg_bytes: Optional[bytes] = None
    if image_b64:
        decoded, img_err = decode_base64_image(image_b64)
        if img_err:
            return {
                "ok": False,
                "error": img_err,
                "barcode": barcode_info,
            }
        uploaded_jpg_bytes = decoded
    elif payload.get("cover_jpg_path"):
        rel_cov = str(payload["cover_jpg_path"]).strip()
        cov_candidate = rel_cov if os.path.isabs(rel_cov) else os.path.join(base_dir, rel_cov)
        if os.path.isfile(cov_candidate):
            with open(cov_candidate, "rb") as cf:
                raw_cov = cf.read()
            if is_valid_jpeg_bytes(raw_cov):
                uploaded_jpg_bytes = raw_cov

    # 2. Optional Vision OCR when photo is provided and barcode/title is missing
    vision_data: Dict[str, Any] = {}
    if uploaded_jpg_bytes and use_llm and (not barcode_info["valid"] or not payload.get("title")):
        v_parsed, v_err, v_sec = analyze_cover_jpg_with_vision(uploaded_jpg_bytes, config)
        timings["vision_ocr_sec"] = round(v_sec, 2)
        if v_err:
            warnings.append(f"Vision OCR atlandı/hata: {v_err}")
        elif v_parsed:
            vision_data = v_parsed
            if not barcode_info["valid"] and v_parsed.get("validated_isbn13"):
                barcode_info = normalize_barcode(v_parsed["validated_isbn13"])

    isbn13 = barcode_info.get("isbn13")
    isbn10 = barcode_info.get("isbn10")

    # 3. Live Online Metadata Lookup (OpenLibrary / Google Books)
    online_meta: Dict[str, Any] = {"found": False, "cover_urls": []}
    if isbn13 and fetch_online:
        t_ol = time.monotonic()
        online_cfg = config.get("online_lookup", {})
        online_meta = lookup_isbn_metadata(
            isbn13,
            providers=online_cfg.get("providers"),
            timeout=int(online_cfg.get("timeout_sec", 8)),
        )
        timings["online_lookup_sec"] = round(time.monotonic() - t_ol, 2)

    # Determine canonical record key
    record_key = isbn13 or f"SCAN_{int(time.time() * 1000)}"

    # Merge factual fields with strict priority: Explicit Input > Online API > Vision OCR
    title = (
        str(payload.get("title") or "").strip()
        or str(online_meta.get("title") or "").strip()
        or str(vision_data.get("title") or "").strip()
    )
    authors = (
        payload.get("authors")
        or online_meta.get("authors")
        or vision_data.get("authors")
        or []
    )
    if isinstance(authors, str):
        authors = [a.strip() for a in authors.split(",") if a.strip()]

    publisher = (
        str(payload.get("publisher") or "").strip()
        or str(online_meta.get("publisher") or "").strip()
        or str(vision_data.get("publisher") or "").strip()
    )
    publish_year = (
        str(payload.get("publish_year") or "").strip()
        or str(online_meta.get("publish_year") or "").strip()
    )
    language = (
        str(payload.get("language") or "").strip()
        or str(online_meta.get("language") or "").strip()
        or str(vision_data.get("language") or "").strip()
    )
    description = (
        str(payload.get("description") or "").strip()
        or str(online_meta.get("description") or "").strip()
        or str(vision_data.get("summary_hint") or "").strip()
    )
    subjects = list(payload.get("subjects") or online_meta.get("subjects") or [])

    # 4. Cover Image Handling (Strictly saved as .jpg)
    cover_info: Dict[str, Any] = {"saved": False, "path": "", "url": "", "source": "none"}
    if uploaded_jpg_bytes:
        saved = save_cover_jpg(uploaded_jpg_bytes, covers_dir=covers_dir, file_stem=record_key)
        if saved["saved"]:
            cover_info = {**saved, "source": "phone_camera_jpg"}
        else:
            warnings.append(str(saved["error"]))
    elif online_meta.get("cover_urls") and fetch_online:
        t_cov = time.monotonic()
        dl_bytes, dl_url = download_cover_jpg(
            online_meta["cover_urls"],
            timeout=int(config.get("online_lookup", {}).get("timeout_sec", 8)),
        )
        timings["cover_download_sec"] = round(time.monotonic() - t_cov, 2)
        if dl_bytes:
            saved = save_cover_jpg(dl_bytes, covers_dir=covers_dir, file_stem=record_key)
            if saved["saved"]:
                cover_info = {**saved, "source": "online_cover_jpg", "origin_url": dl_url}

    # Check if an existing cover JPG is already on disk for this record_key
    if not cover_info["saved"]:
        existing = store.get_book(record_key)
        if existing and existing.get("cover_jpg_path") and os.path.exists(existing["cover_jpg_path"]):
            cover_info = {
                "saved": True,
                "path": existing["cover_jpg_path"],
                "url": existing["cover_jpg_url"],
                "source": "existing_cache_jpg",
            }

    draft_record: Dict[str, Any] = {
        "record_key": record_key,
        "isbn13": isbn13,
        "isbn10": isbn10,
        "barcode_raw": raw_barcode,
        "title": title,
        "authors": authors,
        "publisher": publisher,
        "publish_year": publish_year,
        "language": language,
        "description": description,
        "subjects": subjects,
        "cover_jpg_path": cover_info.get("path") or "",
        "cover_jpg_url": cover_info.get("url") or "",
    }

    # 5. Hybrid LLM Cataloging + Deterministic Post-Gate
    catalog_res, llm_sec, llm_err = catalog_book_hybrid(draft_record, config=config, use_llm=use_llm)
    timings["llm_catalog_sec"] = round(llm_sec, 2)
    if llm_err:
        warnings.append(f"LLM çevrimdışı/hata, deterministik yedek kullanıldı: {llm_err}")

    if catalog_res.get("enriched_fields"):
        draft_record.update(catalog_res["enriched_fields"])

    # Respect explicit manual index edits (Dewey, Category, Keywords) if valid in config
    dewey_map = config.get("dewey_classes") or {"000": "Genel"}
    valid_cats = set(config.get("canonical_categories") or ["UNKNOWN"])

    manual_dewey = str(payload.get("dewey_code") or "").strip()
    final_dewey = manual_dewey if manual_dewey in dewey_map else catalog_res["dewey_code"]
    final_dewey_label = dewey_map.get(final_dewey, catalog_res["dewey_label"])

    manual_cat = str(payload.get("category") or "").strip().upper()
    final_cat = manual_cat if manual_cat in valid_cats else catalog_res["category"]

    manual_kw = payload.get("keywords")
    if isinstance(manual_kw, str):
        manual_kw = [k.strip() for k in manual_kw.split(",") if k.strip()]
    final_keywords = [str(k).strip() for k in manual_kw if str(k).strip()][:8] if manual_kw else catalog_res["keywords"]

    draft_record.update(
        {
            "dewey_code": final_dewey,
            "dewey_label": final_dewey_label,
            "category": final_cat,
            "summary": catalog_res["summary"],
            "keywords": final_keywords,
            "missing_signals": catalog_res["missing_signals"],
            "ai_source": "manual_verified" if (manual_dewey or manual_cat or manual_kw) else catalog_res["ai_source"],
        }
    )

    stored = store.upsert_book(draft_record)
    timings["total_sec"] = round(time.monotonic() - t0, 2)

    return {
        "ok": True,
        "barcode": barcode_info,
        "online_lookup": {
            "found": online_meta.get("found", False),
            "providers_hit": online_meta.get("providers_hit", []),
        },
        "cover": {
            "available": bool(stored.get("cover_jpg_url")),
            "format": "JPG" if stored.get("cover_jpg_url") else None,
            "source": cover_info.get("source"),
            "path": stored.get("cover_jpg_path") or None,
            "url": stored.get("cover_jpg_url") or None,
        },
        "book": stored,
        "warnings": warnings,
        "timings": timings,
    }


def reprocess_books_with_llm(
    store: LibraryStore,
    config: Dict[str, Any],
    limit: int = 100,
    force_all: bool = False,
) -> Dict[str, Any]:
    """Re-run hybrid LLM cataloging on existing SQLite books."""
    books = store.list_books(limit=limit)
    updated = []
    errors = []

    for b in books:
        if not force_all and b.get("ai_source") == "local_ollama_hybrid":
            continue
        cov_path = b.get("cover_jpg_path") or ""
        if cov_path and os.path.isfile(cov_path) and (not b.get("title") or not b.get("isbn13")):
            with open(cov_path, "rb") as cf:
                cov_bytes = cf.read()
            if is_valid_jpeg_bytes(cov_bytes):
                v_parsed, _, _ = analyze_cover_jpg_with_vision(cov_bytes, config)
                if v_parsed:
                    if not b.get("title") and v_parsed.get("title"):
                        b["title"] = str(v_parsed["title"]).strip()
                    if not b.get("authors") and v_parsed.get("authors"):
                        b["authors"] = v_parsed["authors"]
                    if not b.get("publisher") and v_parsed.get("publisher"):
                        b["publisher"] = str(v_parsed["publisher"]).strip()
                    if not b.get("language") and v_parsed.get("language"):
                        b["language"] = str(v_parsed["language"]).strip()
                    if not b.get("description") and v_parsed.get("summary_hint"):
                        b["description"] = str(v_parsed["summary_hint"]).strip()
                    if not b.get("isbn13") and v_parsed.get("validated_isbn13"):
                        iso = normalize_barcode(v_parsed["validated_isbn13"])
                        if iso.get("valid"):
                            b["isbn13"] = iso.get("isbn13")
                            b["isbn10"] = iso.get("isbn10")
        catalog_res, elapsed, err = catalog_book_hybrid(b, config=config, use_llm=True)
        if err:
            errors.append(f"{b['record_key']}: {err}")
            continue
        if catalog_res.get("enriched_fields"):
            b.update(catalog_res["enriched_fields"])
        b.update(
            {
                "dewey_code": catalog_res["dewey_code"],
                "dewey_label": catalog_res["dewey_label"],
                "category": catalog_res["category"],
                "summary": catalog_res["summary"],
                "keywords": catalog_res["keywords"],
                "missing_signals": catalog_res["missing_signals"],
                "ai_source": catalog_res["ai_source"],
            }
        )
        saved = store.upsert_book(b)
        updated.append(saved)

    return {
        "ok": True,
        "processed_count": len(updated),
        "updated_books": updated,
        "errors": errors,
    }

