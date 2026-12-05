"""Deterministic JPG cover image validator and local file store."""

from __future__ import annotations

import base64
import os
import re
import time
from typing import Dict, Optional, Tuple


JPEG_SOI = b"\xff\xd8\xff"


def is_valid_jpeg_bytes(data: bytes) -> bool:
    """Verify binary payload starts with JPEG SOI magic bytes and has non-trivial size."""
    return isinstance(data, (bytes, bytearray)) and len(data) >= 128 and data[:3] == JPEG_SOI


def sanitize_filename_stem(stem: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]", "", str(stem or "")).strip("_-")
    if not safe:
        safe = f"book_{int(time.time() * 1000)}"
    return safe[:64]


def decode_base64_image(b64_str: str) -> Tuple[Optional[bytes], Optional[str]]:
    """Decode raw or data-URI base64 string into bytes."""
    if not b64_str or not isinstance(b64_str, str):
        return None, "Empty base64 image"
    payload = b64_str.strip()
    if "," in payload and payload.lower().startswith("data:"):
        header, payload = payload.split(",", 1)
        if "image/jpeg" not in header.lower() and "image/jpg" not in header.lower():
            return None, f"Only JPEG (JPG) format is accepted, got header: {header}"
    try:
        raw = base64.b64decode(payload, validate=False)
    except Exception as exc:
        return None, f"Base64 decode error: {exc}"
    if not is_valid_jpeg_bytes(raw):
        return None, "Payload does not have valid JPG/JPEG magic bytes (FF D8 FF)"
    return raw, None


def save_cover_jpg(
    raw_bytes: bytes,
    covers_dir: str,
    file_stem: str,
) -> Dict[str, object]:
    """Validate JPEG bytes and persist strictly as <covers_dir>/<stem>.jpg."""
    if not is_valid_jpeg_bytes(raw_bytes):
        return {
            "saved": False,
            "error": "Invalid JPEG bytes (must start with FF D8 FF and be >= 128 bytes)",
            "filename": None,
            "path": None,
            "url": None,
            "size_bytes": len(raw_bytes) if raw_bytes else 0,
        }

    os.makedirs(covers_dir, exist_ok=True)
    stem = sanitize_filename_stem(file_stem)
    filename = f"{stem}.jpg"
    full_path = os.path.join(covers_dir, filename)
    with open(full_path, "wb") as f:
        f.write(raw_bytes)

    return {
        "saved": True,
        "error": None,
        "filename": filename,
        "path": full_path.replace("\\", "/"),
        "url": f"/covers/{filename}",
        "size_bytes": len(raw_bytes),
    }
