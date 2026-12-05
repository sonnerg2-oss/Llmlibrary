"""Deterministic ISBN-10, ISBN-13, and EAN-13 barcode validation & normalization."""

from __future__ import annotations

import re
from typing import Dict, Optional


def clean_barcode(raw: str) -> str:
    """Strip hyphens, spaces, and non-ISBN characters while keeping X for ISBN-10."""
    if not raw:
        return ""
    cleaned = re.sub(r"[^0-9Xx]", "", str(raw)).upper()
    return cleaned


def is_valid_isbn10(code: str) -> bool:
    code = clean_barcode(code)
    if len(code) != 10:
        return False
    if not re.match(r"^[0-9]{9}[0-9X]$", code):
        return False
    total = 0
    for idx, ch in enumerate(code):
        val = 10 if ch == "X" else int(ch)
        total += val * (10 - idx)
    return total % 11 == 0


def is_valid_isbn13(code: str) -> bool:
    code = clean_barcode(code)
    if len(code) != 13 or not code.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(code[:12]):
        weight = 1 if idx % 2 == 0 else 3
        total += int(ch) * weight
    check = (10 - (total % 10)) % 10
    return check == int(code[12])


def isbn10_to_isbn13(code: str) -> Optional[str]:
    code = clean_barcode(code)
    if not is_valid_isbn10(code):
        return None
    core = "978" + code[:9]
    total = sum(int(ch) * (1 if idx % 2 == 0 else 3) for idx, ch in enumerate(core))
    check = (10 - (total % 10)) % 10
    return core + str(check)


def isbn13_to_isbn10(code: str) -> Optional[str]:
    code = clean_barcode(code)
    if not is_valid_isbn13(code) or not code.startswith("978"):
        return None
    core = code[3:12]
    total = sum(int(ch) * (10 - idx) for idx, ch in enumerate(core))
    rem = 11 - (total % 11)
    if rem == 10:
        check = "X"
    elif rem == 11:
        check = "0"
    else:
        check = str(rem)
    return core + check


def normalize_barcode(raw: str) -> Dict[str, Optional[str]]:
    """Deterministically parse barcode into canonical ISBN-13 / ISBN-10 / EAN metadata."""
    cleaned = clean_barcode(raw)
    if not cleaned:
        return {
            "raw": raw or "",
            "cleaned": "",
            "valid": False,
            "format": "EMPTY",
            "isbn13": None,
            "isbn10": None,
            "is_book_isbn": False,
        }

    if len(cleaned) == 13 and is_valid_isbn13(cleaned):
        is_book = cleaned.startswith(("978", "979"))
        return {
            "raw": raw,
            "cleaned": cleaned,
            "valid": True,
            "format": "ISBN_13" if is_book else "EAN_13",
            "isbn13": cleaned,
            "isbn10": isbn13_to_isbn10(cleaned) if cleaned.startswith("978") else None,
            "is_book_isbn": is_book,
        }

    if len(cleaned) == 10 and is_valid_isbn10(cleaned):
        isbn13 = isbn10_to_isbn13(cleaned)
        return {
            "raw": raw,
            "cleaned": cleaned,
            "valid": True,
            "format": "ISBN_10",
            "isbn13": isbn13,
            "isbn10": cleaned,
            "is_book_isbn": True,
        }

    return {
        "raw": raw,
        "cleaned": cleaned,
        "valid": False,
        "format": "INVALID",
        "isbn13": None,
        "isbn10": None,
        "is_book_isbn": False,
    }


def extract_isbn_from_text(text: str) -> Optional[str]:
    """Find the first valid ISBN-13 or ISBN-10 inside arbitrary OCR/description text."""
    if not text:
        return None
    candidates = re.findall(r"(?:97[89][-\s]?)?(?:[0-9][-\s]?){9}[0-9Xx]", text)
    for cand in candidates:
        info = normalize_barcode(cand)
        if info["valid"] and info["is_book_isbn"]:
            return info["isbn13"]
    return None
